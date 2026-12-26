// Package auth manages Web console accounts, roles, sessions, and login protection.
//
// It maps to the controls in ISO/IEC 27001:2022 Annex A:
//   - A.5.15/A.5.18/A.8.2 access control and privilege: admin / operator / viewer roles, least privilege
//   - A.5.17/A.8.5 authentication information and secure authentication: passwords stored with PBKDF2-SHA256 (600,000 iterations, the OWASP recommendation),
//     password complexity requirements, forced password change on first login, lockout after repeated failures, session idle and absolute timeouts
package auth

import (
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
)

// Roles
const (
	Admin    = "admin"    // full access: accounts, notification channels, device credentials, audit
	Operator = "operator" // edit rules, handle alerts
	Viewer   = "viewer"   // read-only
)

var Roles = map[string]string{Admin: "Administrator", Operator: "Operator", Viewer: "Read-only"}

var rank = map[string]int{Viewer: 1, Operator: 2, Admin: 3}

// Allows reports whether role have has the permission need requires.
func Allows(have, need string) bool { return rank[have] >= rank[need] && rank[need] > 0 }

// iterations is the PBKDF2 iteration count for new passwords; only tests lower it (each password stores its own count, so verification is unaffected).
var iterations = 600000

const (
	MaxFails        = 5
	LockFor         = 15 * time.Minute
	IdleTimeout     = 30 * time.Minute
	RememberTimeout = 7 * 24 * time.Hour
	AbsTimeout      = 12 * time.Hour
	MinPassLen      = 12
	failWindow      = 15 * time.Minute
	maxIPFails      = 20
	sessionBytes    = 32
)

// User is an account.
type User struct {
	Name       string    `json:"name"`
	Role       string    `json:"role"`
	Disabled   bool      `json:"disabled,omitempty"`
	MustChange bool      `json:"must_change,omitempty"` // must change password at next login
	Created    time.Time `json:"created"`
	PassChange time.Time `json:"pass_changed"`
	LastLogin  time.Time `json:"last_login,omitempty"`
	Salt       string    `json:"salt,omitempty"`
	Hash       string    `json:"hash,omitempty"`
	Iter       int       `json:"iter,omitempty"`
}

// Public strips the password hash for API responses.
func (u User) Public() User { u.Salt, u.Hash, u.Iter = "", "", 0; return u }

// Session is one login.
type Session struct {
	Remember bool
	User     string
	Role     string
	IP       string
	Created  time.Time
	Last     time.Time
	CSRF     string
	done     chan struct{} // closed when the session is ended or pruned
}

var closedSessionCh = func() <-chan struct{} {
	ch := make(chan struct{})
	close(ch)
	return ch
}()

type fail struct {
	n     int
	first time.Time
	until time.Time
}

// Store holds accounts (data/users.json, mode 0600) and sessions (in memory only; a restart requires logging in again).
type Store struct {
	path     string
	login    sync.Mutex // one password check at a time; taken before mu, which is not held meanwhile
	mu       sync.Mutex
	users    map[string]*User
	sessions map[string]*Session
	fails    map[string]*fail // by username, by IP
	now      func() time.Time
}

var reName = regexp.MustCompile(`^[A-Za-z0-9._@-]{1,64}$`)

// Open reads the accounts file.
func Open(dir string) (*Store, error) {
	s := &Store{path: filepath.Join(dir, "users.json"), users: map[string]*User{},
		sessions: map[string]*Session{}, fails: map[string]*fail{}, now: time.Now}
	b, err := os.ReadFile(s.path)
	if os.IsNotExist(err) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var list []*User
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("users.json is malformed: %w", err)
	}
	for _, u := range list {
		s.users[u.Name] = u
	}
	return s, nil
}

// Empty reports whether there are no accounts yet.
func (s *Store) Empty() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.users) == 0
}

// Bootstrap creates the initial administrator when there are no accounts. An empty password is generated randomly and returned, and must be changed at first login.
func (s *Store) Bootstrap(name, password string) (string, error) {
	if !s.Empty() {
		return "", nil
	}
	must := false
	if password == "" {
		password, must = RandomPasswordFor(name), true
	}
	if err := s.create(name, Admin, password, must, false); err != nil {
		return "", err
	}
	return password, nil
}

// RandomPassword generates a 24-character random password (rejection sampling, no modulo bias) containing all four character classes.
func RandomPassword() string {
	const cs = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789-_!@#%"
	const limit = 256 - 256%len(cs)
	out := make([]byte, 0, 24)
	buf := make([]byte, 32)
	for len(out) < 20 {
		rand.Read(buf)
		for _, c := range buf {
			if int(c) < limit && len(out) < 20 {
				out = append(out, cs[int(c)%len(cs)])
			}
		}
	}
	return string(out) + "a1A-"
}

// RandomPasswordFor generates a random password guaranteed to satisfy the password policy (including not containing the username).
func RandomPasswordFor(name string) string {
	for {
		if p := RandomPassword(); CheckPassword(name, p) == nil {
			return p
		}
	}
}

// CheckPassword checks password complexity: at least 12 characters, at least three of uppercase, lowercase, digits, and symbols, and must not contain the username (when it is 3+ characters).
func CheckPassword(name, p string) error {
	if len([]rune(p)) < MinPassLen {
		return fmt.Errorf("the password must have at least %d characters", MinPassLen)
	}
	if len(p) > 256 {
		return errors.New("the password is too long")
	}
	var up, lo, dg, sy bool
	for _, r := range p {
		switch {
		case unicode.IsUpper(r):
			up = true
		case unicode.IsLower(r):
			lo = true
		case unicode.IsDigit(r):
			dg = true
		default:
			sy = true
		}
	}
	n := 0
	for _, b := range []bool{up, lo, dg, sy} {
		if b {
			n++
		}
	}
	if n < 3 {
		return errors.New("the password must contain at least three of upper case letters, lower case letters, digits and symbols")
	}
	// A very short username (1-2 characters) would make this rule reject many normal passwords, so it only applies to usernames of 3+ characters
	if len([]rune(name)) >= 3 && strings.Contains(strings.ToLower(p), strings.ToLower(name)) {
		return errors.New("the password must not contain the user name")
	}
	return nil
}

func hash(p string, salt []byte, iter int) string {
	k, _ := pbkdf2.Key(sha256.New, p, salt, iter, 32) // fails only in FIPS-only mode for keys under 112 bits; this key is 256 bits
	return base64.StdEncoding.EncodeToString(k)
}

func (u *User) setPassword(p string, now time.Time) {
	salt := make([]byte, 16)
	rand.Read(salt)
	u.Salt, u.Iter = base64.StdEncoding.EncodeToString(salt), iterations
	u.Hash = hash(p, salt, iterations)
	u.PassChange = now
}

func (u *User) verify(p string) bool {
	salt, err := base64.StdEncoding.DecodeString(u.Salt)
	if err != nil || u.Iter <= 0 {
		return false
	}
	return subtle.ConstantTimeCompare([]byte(hash(p, salt, u.Iter)), []byte(u.Hash)) == 1
}

// Used to do equally expensive work when the user does not exist, so response timing does not reveal whether a username exists.
var dummy = func() *User { u := &User{}; u.setPassword("dummy-password-Aa1!", time.Time{}); return u }()

func (s *Store) create(name, role, password string, must, lock bool) error {
	if !reName.MatchString(name) {
		return errors.New("a user name may contain only letters, digits and . _ @ -, up to 64 characters")
	}
	if rank[role] == 0 {
		return fmt.Errorf("unknown role: %s", role)
	}
	if err := CheckPassword(name, password); err != nil {
		return err
	}
	if lock {
		s.mu.Lock()
		defer s.mu.Unlock()
	}
	if s.users[name] != nil {
		return fmt.Errorf("user %s already exists", name)
	}
	now := s.now()
	u := &User{Name: name, Role: role, MustChange: must, Created: now}
	u.setPassword(password, now)
	s.users[name] = u
	return s.save()
}

// Create adds an account (administrator action). New accounts must change their password at first login.
func (s *Store) Create(name, role, password string) error {
	return s.create(name, role, password, true, true)
}

// Update changes the role or disabled state, or resets the password (when password is non-empty; it must then be changed at first login). Removing the last usable administrator is not allowed.
func (s *Store) Update(name, role string, disabled bool, password string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return fmt.Errorf("user %s does not exist", name)
	}
	if rank[role] == 0 {
		return fmt.Errorf("unknown role: %s", role)
	}
	if u.Role == Admin && !u.Disabled && (role != Admin || disabled) && s.admins() <= 1 {
		return errors.New("at least one active administrator is required")
	}
	if password != "" {
		if err := CheckPassword(name, password); err != nil {
			return err
		}
		u.setPassword(password, s.now())
		u.MustChange = true
	}
	u.Role, u.Disabled = role, disabled
	s.dropSessions(name) // require a fresh login after permission or password changes
	return s.save()
}

// Delete removes an account.
func (s *Store) Delete(name string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil {
		return fmt.Errorf("user %s does not exist", name)
	}
	if u.Role == Admin && !u.Disabled && s.admins() <= 1 {
		return errors.New("at least one active administrator is required")
	}
	delete(s.users, name)
	s.dropSessions(name)
	return s.save()
}

func (s *Store) admins() int {
	n := 0
	for _, u := range s.users {
		if u.Role == Admin && !u.Disabled {
			n++
		}
	}
	return n
}

// ChangePassword lets a user change their own password; the old password must be verified.
func (s *Store) ChangePassword(name, old, new string) error {
	s.login.Lock()
	defer s.login.Unlock()
	was, ok := s.checkPassword(name, old)
	if !ok {
		return errors.New("the current password is incorrect")
	}
	if old == new {
		return errors.New("the new password must differ from the current one")
	}
	if err := CheckPassword(name, new); err != nil {
		return err
	}
	next := was
	next.setPassword(new, s.now())
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	if u == nil || u.Hash != was.Hash { // an administrator reset or deleted the account meanwhile
		return errors.New("the current password is incorrect")
	}
	u.Salt, u.Hash, u.Iter, u.PassChange = next.Salt, next.Hash, next.Iter, next.PassChange
	u.MustChange = false
	// Keep the ordinary first-login session, but revoke every trusted device.
	for k, session := range s.sessions {
		if session.User == name && session.Remember {
			s.endSessionLocked(k)
		}
	}
	return s.save()
}

// List returns all accounts (without password hashes).
func (s *Store) List() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, u.Public())
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// ErrLocked means the account or source IP is temporarily locked after repeated failures.
var ErrLocked = errors.New("too many failed sign-ins; locked temporarily, try again in 15 minutes")

// ErrBadLogin does not distinguish a wrong username from a wrong password, so it cannot be used to probe usernames.
var ErrBadLogin = errors.New("incorrect user name or password")

func (s *Store) locked(k string, now time.Time) bool {
	f := s.fails[k]
	return f != nil && now.Before(f.until)
}

func (s *Store) isLocked(name, ip string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	return s.locked("u:"+name, now) || s.locked("ip:"+ip, now)
}

// checkPassword compares a password without holding s.mu: the hash is slow on purpose, and every
// request of every signed-in user needs that lock. It returns the account as it was checked.
// An unknown name takes as long as a known one.
func (s *Store) checkPassword(name, password string) (User, bool) {
	s.mu.Lock()
	u, known := s.users[name]
	var was User
	if known {
		was = *u
	}
	s.mu.Unlock()
	if !known {
		dummy.verify(password)
		return was, false
	}
	return was, was.verify(password)
}

func (s *Store) addFail(k string, max int, now time.Time) {
	f := s.fails[k]
	if f == nil || now.Sub(f.first) > failWindow {
		f = &fail{first: now}
		s.fails[k] = f
	}
	f.n++
	if f.n >= max {
		f.until = now.Add(LockFor)
	}
}

// Login verifies the username and password and returns a session token on success.
func (s *Store) Login(name, password, ip string) (string, *Session, error) {
	return s.LoginWithRemember(name, password, ip, false)
}

// LoginWithRemember allows a fixed seven-day session on a trusted device.
func (s *Store) LoginWithRemember(name, password, ip string, remember bool) (string, *Session, error) {
	if s.isLocked(name, ip) { // answered without waiting, so a locked-out source cannot hold up everyone else's sign-in
		return "", nil, ErrLocked
	}
	s.login.Lock()
	defer s.login.Unlock()
	if s.isLocked(name, ip) {
		return "", nil, ErrLocked
	}
	was, ok := s.checkPassword(name, password)
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	u := s.users[name]
	if !ok || u == nil || u.Disabled || u.Hash != was.Hash {
		s.addFail("u:"+name, MaxFails, now)
		s.addFail("ip:"+ip, maxIPFails, now)
		if s.locked("u:"+name, now) {
			return "", nil, ErrLocked
		}
		return "", nil, ErrBadLogin
	}
	delete(s.fails, "u:"+name)
	u.LastLogin = now
	if err := s.save(); err != nil {
		// the login itself is valid; only the last-login time is lost, so do not lock the user out
		log.Printf("cannot save the last sign-in time: %v", err)
	}
	tok := token()
	sess := &Session{Remember: remember && !u.MustChange, User: name, Role: u.Role, IP: ip, Created: now, Last: now, CSRF: token(), done: make(chan struct{})}
	s.sessions[digest(tok)] = sess
	return tok, sess, nil
}

func token() string {
	b := make([]byte, sessionBytes)
	rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

// The session table stores only token digests, so a memory dump yields no usable token.
func digest(tok string) string {
	h := sha256.Sum256([]byte(tok))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func (s *Session) Lifetime() time.Duration {
	if s.Remember {
		return RememberTimeout
	}
	return AbsTimeout
}

func (s *Session) IdleLimit() time.Duration {
	if s.Remember {
		return RememberTimeout
	}
	return IdleTimeout
}

func (s *Session) expired(now time.Time) bool {
	if s.Remember {
		return now.Sub(s.Created) >= RememberTimeout
	}
	return now.Sub(s.Last) > IdleTimeout || now.Sub(s.Created) > AbsTimeout
}

// Session validates a token and deletes it if expired. It returns a copy.
func (s *Store) Session(tok string) (*Session, bool) {
	if tok == "" {
		return nil, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest(tok)
	sess := s.sessions[k]
	if sess == nil {
		return nil, false
	}
	now := s.now()
	if sess.expired(now) {
		s.endSessionLocked(k)
		return nil, false
	}
	sess.Last = now
	cp := *sess
	return &cp, true
}

// Valid reports whether a session is still good without counting as activity: a page left open does not keep it alive.
func (s *Store) Valid(tok string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest(tok)
	sess := s.sessions[k]
	if sess == nil {
		return false
	}
	if sess.expired(s.now()) {
		s.endSessionLocked(k)
		return false
	}
	return true
}

// SessionDone returns a channel that is closed as soon as the session ends
// (logout, password change, account disable/delete, backup restore, or expiry).
// If the session is already gone or expired, an already-closed channel is returned.
func (s *Store) SessionDone(tok string) <-chan struct{} {
	if tok == "" {
		return closedSessionCh
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := digest(tok)
	sess := s.sessions[k]
	if sess == nil {
		return closedSessionCh
	}
	if sess.expired(s.now()) {
		s.endSessionLocked(k)
		return closedSessionCh
	}
	return sess.done
}

func (s *Store) endSessionLocked(k string) {
	if sess, ok := s.sessions[k]; ok {
		delete(s.sessions, k)
		if sess.done != nil {
			close(sess.done)
		}
	}
}

// MustChange reports whether the user must change their password before using other features.
func (s *Store) MustChange(name string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	u := s.users[name]
	return u != nil && u.MustChange
}

// Logout ends a session.
func (s *Store) Logout(tok string) {
	s.mu.Lock()
	s.endSessionLocked(digest(tok))
	s.mu.Unlock()
}

func (s *Store) dropSessions(name string) {
	for k, v := range s.sessions {
		if v.User == name {
			s.endSessionLocked(k)
		}
	}
}

// GC removes expired sessions and failure records.
func (s *Store) GC() {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	for k, v := range s.sessions {
		if v.expired(now) {
			s.endSessionLocked(k)
		}
	}
	for k, f := range s.fails {
		if now.Sub(f.first) > failWindow && now.After(f.until) {
			delete(s.fails, k)
		}
	}
}

func (s *Store) save() error {
	list := make([]*User, 0, len(s.users))
	for _, u := range s.users {
		list = append(list, u)
	}
	sort.Slice(list, func(i, j int) bool { return list[i].Name < list[j].Name })
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	_, err = f.Write(b)
	if err := errors.Join(err, f.Sync(), f.Close()); err != nil { // without the sync a power failure can leave an empty file, and nobody could sign in
		return errors.Join(err, os.Remove(tmp))
	}
	return os.Rename(tmp, s.path)
}

// Export returns all accounts (including password hashes) for backup. Administrators only.
func (s *Store) Export() []User {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]User, 0, len(s.users))
	for _, u := range s.users {
		out = append(out, *u)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Import replaces all accounts from a backup and clears all sessions. There must be at least one usable administrator, otherwise it is refused, so a restore cannot leave nobody able to log in.
func (s *Store) Import(list []User) error {
	seen := map[string]bool{}
	admin := false
	for _, u := range list {
		if !reName.MatchString(u.Name) || seen[u.Name] {
			return fmt.Errorf("invalid or duplicate account name: %q", u.Name)
		}
		if _, ok := Roles[u.Role]; !ok {
			return fmt.Errorf("account %s has an invalid role: %q", u.Name, u.Role)
		}
		if u.Hash == "" || u.Salt == "" || u.Iter < 100000 {
			return fmt.Errorf("account %s has no password hash", u.Name)
		}
		seen[u.Name] = true
		admin = admin || (u.Role == Admin && !u.Disabled)
	}
	if !admin {
		return errors.New("the backup contains no usable administrator account")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.users
	s.users = map[string]*User{}
	for i := range list {
		u := list[i]
		s.users[u.Name] = &u
	}
	if err := s.save(); err != nil {
		s.users = old
		return err
	}
	for k := range s.sessions {
		s.endSessionLocked(k)
	}
	return nil
}

// Throttle records one failure (e.g. a wrong receive token); returning false means the source is temporarily blocked.
func (s *Store) Throttle(key string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.locked(key, now) {
		return false
	}
	s.addFail(key, maxIPFails, now)
	return true
}

// SetWorkFactorForTests lowers the iteration count for new passwords, for tests in other packages only (each password stores its own count, so existing accounts are unaffected).
func SetWorkFactorForTests(n int) { iterations = n }
