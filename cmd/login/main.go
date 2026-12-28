// WorkBuddy OAuth device login. poll is the legacy JSON interface.
// poll-save stores credentials directly and never prints them.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	auth2 "github.com/linguo2625469/workbuddy2api-panel/internal/auth"
	"github.com/linguo2625469/workbuddy2api-panel/internal/loginsite"
)

var exitFunc = os.Exit

func realmConfig(realm string) (base, origin string) {
	s := loginsite.ForRealm(realm)
	return s.API, s.Origin
}

func fatal(format string, args ...any) {
	fmt.Fprintf(os.Stderr, "login: "+format+"\n", args...)
	exitFunc(1)
}

const (
	realmCN     = "cn"
	realmGlobal = "global"
)

func parseRealmArgs(args []string) (realm string, rest []string, err error) {
	realm = realmCN
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--realm":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--realm requires a value")
			}
			v := strings.ToLower(strings.TrimSpace(args[i+1]))
			if v != realmCN && v != realmGlobal {
				return "", nil, fmt.Errorf("invalid --realm %q (want cn|global)", args[i+1])
			}
			realm = v
			i++
		case strings.HasPrefix(a, "--realm="):
			v := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(a, "--realm=")))
			if v != realmCN && v != realmGlobal {
				return "", nil, fmt.Errorf("invalid --realm %q (want cn|global)", v)
			}
			realm = v
		default:
			rest = append(rest, a)
		}
	}
	return realm, rest, nil
}

func resolveRealmInput(input string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(input)) {
	case "", "1", "cn":
		return realmCN, true
	case "2", "global":
		return realmGlobal, true
	}
	return "", false
}

func parseSiteArgs(args []string) (site loginsite.Site, rest []string, err error) {
	var siteID string
	var kept []string
	for i := 0; i < len(args); i++ {
		a := args[i]
		switch {
		case a == "--site":
			if i+1 >= len(args) {
				return loginsite.Site{}, nil, fmt.Errorf("--site requires a value")
			}
			siteID = args[i+1]
			i++
		case strings.HasPrefix(a, "--site="):
			siteID = strings.TrimPrefix(a, "--site=")
		default:
			kept = append(kept, a)
		}
	}
	if siteID != "" {
		id := strings.ToLower(strings.TrimSpace(siteID))
		if !loginsite.ValidID(id) {
			return loginsite.Site{}, nil, fmt.Errorf("invalid --site %q (want cn|intl|workbuddy)", siteID)
		}
		_, kept, err = parseRealmArgs(kept)
		if err != nil {
			return loginsite.Site{}, nil, err
		}
		return loginsite.For(id), kept, nil
	}
	realm, kept, err := parseRealmArgs(kept)
	if err != nil {
		return loginsite.Site{}, nil, err
	}
	return loginsite.ForRealm(realm), kept, nil
}

func promptRealm(in io.Reader, out io.Writer) string {
	fmt.Fprintln(out, "选择登录版本: 1) 国内版(cn) 2) 国际版(global) [默认 1/cn]: ")
	line, err := bufio.NewReader(in).ReadString('\n')
	if err != nil && line == "" {
		return realmCN
	}
	if realm, ok := resolveRealmInput(line); ok {
		return realm
	}
	fmt.Fprintln(out, "无效选择，默认国内版 cn")
	return realmCN
}

func runURL(site loginsite.Site, statePath string, client *http.Client, out io.Writer) {
	lock, err := lockState(statePath)
	if err != nil {
		fatal("login state busy or unavailable")
		return
	}
	defer lock.Close()
	created := time.Now().UTC()
	stateURL, _, _, _ := site.Endpoints()
	data, _, err := loginsite.DoJSON(client, http.MethodPost, stateURL, site.HeadersForState(loginDeviceToken()), []byte("{}"))
	if err != nil {
		fatal("auth state failed: %v", err)
	}
	var st struct {
		State   string `json:"state"`
		AuthURL string `json:"authUrl"`
	}
	if err := json.Unmarshal(data, &st); err != nil || strings.TrimSpace(st.State) == "" || strings.TrimSpace(st.AuthURL) == "" {
		fatal("auth state: missing state or authUrl")
	}
	ls := loginState{State: st.State, Realm: site.Realm, Site: site.ID, CreatedAt: created}
	if !ls.validAt(time.Now()) || saveState(statePath, ls) != nil {
		fatal("cannot save login state")
		return
	}
	fmt.Fprintln(out, loginsite.DecorateAuthURL(st.AuthURL, site, loginDeviceNonce(), loginsite.NewLoginSessionID()))
}

func loginDeviceNonce() string {
	return strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_NONCE"))
}

func loginDeviceToken() string {
	if v := strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_TOKEN")); v != "" {
		return v
	}
	if p := strings.TrimSpace(os.Getenv("CODEBUDDY_LOGIN_DEVICE_TOKEN_FILE")); p != "" {
		if b, err := os.ReadFile(p); err == nil {
			return strings.TrimSpace(string(b))
		}
	}
	return ""
}

// Match the panel UID rules before deriving a credential filename.
var loginUID = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func runPoll(site loginsite.Site, statePath string, client *http.Client, out io.Writer) {
	if err := poll(site, statePath, client, out, ""); err != nil {
		fatal("%v", err)
	}
}

// A new process cannot safely resume an account lookup without persisting
// the issued tokens. Leave state consumed and require a new authorization.
func pollFailure(path string, ls loginState, stage string, err error) error {
	var failure *loginsite.ResponseError
	if !errors.As(err, &failure) {
		return fmt.Errorf("%s endpoint error, restart login", stage)
	}
	wait := ""
	if !failure.RetryAt.IsZero() {
		ls.RetryAt = failure.RetryAt.UTC().Format(time.RFC3339Nano)
		wait = " retry_at=" + ls.RetryAt
	}
	if stage == "token" && !failure.Fatal && (loginsite.CodePending(failure.Code) || wait != "") && ls.validAt(time.Now()) && failure.RetryAt.Before(ls.CreatedAt.Add(stateTTL)) {
		if saveState(path, ls) != nil {
			return errors.New("cannot save login wait")
		}
		return fmt.Errorf("waiting for login (code=%d)%s，请稍后使用相同站点执行 login poll-save 保存", failure.Code, wait)
	}
	return fmt.Errorf("%s login stopped (code=%d)%s, restart login", stage, failure.Code, wait)
}

func poll(site loginsite.Site, statePath string, client *http.Client, out io.Writer, authDir string) error {
	lock, err := lockState(statePath)
	if err != nil {
		return errors.New("login state busy or unavailable")
	}
	defer lock.Close()
	ls, err := takeState(statePath, site)
	if err != nil {
		return err
	}
	state := url.QueryEscape(ls.State)
	_, tokenURL, accountURL, _ := site.Endpoints()
	issued := time.Now()
	tokRaw, _, err := loginsite.DoJSON(client, http.MethodGet, tokenURL+state, site.HeadersForToken(), nil)
	if err != nil {
		return pollFailure(statePath, ls, "token", err)
	}
	if !ls.validAt(time.Now()) {
		return errors.New("login expired")
	}
	var tok struct {
		AccessToken  string `json:"accessToken"`
		RefreshToken string `json:"refreshToken"`
		ExpiresIn    int64  `json:"expiresIn"`
		Domain       string `json:"domain"`
	}
	if len(tokRaw) > 0 && json.Unmarshal(tokRaw, &tok) != nil {
		return errors.New("invalid login token")
	}
	if strings.TrimSpace(tok.AccessToken) == "" {
		if tok.RefreshToken != "" {
			return errors.New("invalid login token")
		}
		return pollFailure(statePath, ls, "token", &loginsite.ResponseError{Code: loginsite.CodeRetryFetchToken})
	}
	if strings.TrimSpace(tok.RefreshToken) == "" || tok.ExpiresIn <= 0 || tok.ExpiresIn >= loginsite.MaxTokenLifetimeSeconds {
		return errors.New("invalid login token")
	}
	if strings.TrimSpace(tok.Domain) == "" {
		tok.Domain = site.Domain
	}
	if auth2.ResolveRealm("", tok.Domain) != site.Realm {
		return errors.New("token realm mismatch")
	}
	expiresAt := issued.Unix() + tok.ExpiresIn
	if time.Now().Unix() >= expiresAt {
		return errors.New("login expired")
	}
	var acct struct {
		UID          string `json:"uid"`
		EnterpriseID string `json:"enterpriseId"`
		Nickname     string `json:"nickname"`
	}
	acctRaw, _, errAcct := loginsite.DoJSON(client, http.MethodGet, accountURL+state, site.HeadersForAccount(tok.AccessToken), nil)
	if errAcct != nil {
		return pollFailure(statePath, ls, "account", errAcct)
	}
	if json.Unmarshal(acctRaw, &acct) != nil || !loginUID.MatchString(acct.UID) {
		return errors.New("invalid account response or uid, restart login")
	}
	now := time.Now()
	if !ls.validAt(now) || now.Unix() >= expiresAt {
		return errors.New("login expired")
	}
	if authDir != "" {
		a := &auth2.Auth{
			AccessToken: tok.AccessToken, RefreshToken: tok.RefreshToken,
			ExpiresAt: expiresAt, Domain: tok.Domain,
			UID: acct.UID, EnterpriseID: acct.EnterpriseID, Nickname: acct.Nickname,
		}
		a.SetIssuedAt(issued)
		_, _ = a.BackfillRealm()
		if err := saveLogin(authDir, a, ls); err != nil {
			return errors.New("credential save refused or failed, restart login")
		}
		_, err := fmt.Fprintln(out, "登录凭据已保存。")
		if err != nil {
			return errors.New("credential saved, cannot display confirmation")
		}
		return nil
	}
	oraw, _ := json.Marshal(buildLoginOutput(tok, site.Realm, acct))
	if _, err := fmt.Fprintln(out, string(oraw)); err != nil {
		return errors.New("write login result failed")
	}
	return nil
}

func buildLoginOutput(tok struct {
	AccessToken  string `json:"accessToken"`
	RefreshToken string `json:"refreshToken"`
	ExpiresIn    int64  `json:"expiresIn"`
	Domain       string `json:"domain"`
}, realm string, acct struct {
	UID          string `json:"uid"`
	EnterpriseID string `json:"enterpriseId"`
	Nickname     string `json:"nickname"`
}) map[string]any {
	return map[string]any{
		"access_token":  tok.AccessToken,
		"refresh_token": tok.RefreshToken,
		"expires_in":    tok.ExpiresIn,
		"domain":        tok.Domain,
		"realm":         auth2.ResolveRealm(realm, tok.Domain),
		"uid":           acct.UID,
		"enterprise_id": acct.EnterpriseID,
		"nickname":      acct.Nickname,
	}
}

func main() {
	site, rest, err := parseSiteArgs(os.Args[1:])
	if err != nil {
		fatal("%v (usage: login [--site=cn|intl|workbuddy] [--realm=cn|global] <url|poll|poll-save|realm|site>)", err)
	}
	if len(rest) != 1 {
		fatal("usage: login [--site=cn|intl|workbuddy] [--realm=cn|global] <url|poll|poll-save|realm|site>")
	}
	jar, _ := cookiejar.New(nil)
	client := &http.Client{Timeout: 30 * time.Second, Jar: jar}

	switch rest[0] {
	case "url", "poll", "poll-save":
		path, err := statePath()
		if err != nil {
			fatal("private login directory unavailable")
			return
		}
		if rest[0] == "url" {
			runURL(site, path, client, os.Stdout)
			return
		}
		if rest[0] == "poll" {
			runPoll(site, path, client, os.Stdout)
			return
		}
		if err := poll(site, path, client, os.Stdout, "./auths"); err != nil {
			fatal("%v", err)
		}
	case "realm":
		fmt.Println(promptRealm(os.Stdin, os.Stderr))
	case "site":
		fmt.Println(site.ID)
	default:
		fatal("unknown subcommand %q (want url|poll|poll-save|realm|site)", rest[0])
	}
}
