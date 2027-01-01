package secrets

import (
	"errors"
	"fmt"
	"log"
	"os"
	"os/exec"
	pathpkg "path"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"text/template"

	"pw/internal/config"
	"pw/internal/filehandler"

	gonanoid "github.com/matoous/go-nanoid/v2"
	"gopkg.in/yaml.v3"
)

// maxFilenameLen caps the sanitized base name of a secret file (before the
// uniqueness suffix and the .age extension) so on-disk paths stay portable.
const maxFilenameLen = 40

// nanoidAlphabet / nanoidLen control the generated filenames used in obscure
// mode. Lowercase, digits, underscore and hyphen so on-disk names are friendly.
const (
	nanoidAlphabet = "0123456789abcdefghijklmnopqrstuvwxyz_-"
	nanoidLen      = 12
)

// newNanoid returns a fresh lowercase random id used as an obscure-mode filename.
func newNanoid() (string, error) {
	return gonanoid.Generate(nanoidAlphabet, nanoidLen)
}

// Secret metadata keys. __name is the secret's relative name; __id is a legacy
// field from earlier versions and is dropped on write.
const (
	keyName     = "__name"
	keyLegacyID = "__id"
)

// Secret is a flat string map plus an optional raw payload. Raw holds the
// secret's body exactly as the user wrote it (comments, quoting and key order
// included) and is authoritative: Data is only a parsed view of it, used for
// injection and lookups. An empty Raw means the body is generated from Data.
type Secret struct {
	Raw     string
	Data    map[string]string
	Payload string
	legacy  bool
}

// WithName returns a copy of the secret whose body declares __name=name and no
// __id, preserving every other line verbatim. A programmatic secret without Raw
// is regenerated from Data.
func (s *Secret) WithName(name string) *Secret {
	clone := &Secret{Payload: s.Payload, legacy: s.legacy}
	clone.Data = make(map[string]string, len(s.Data))
	for k, v := range s.Data {
		clone.Data[k] = v
	}
	clone.Data[keyName] = name
	delete(clone.Data, keyLegacyID)
	if strings.TrimSpace(s.Raw) == "" {
		clone.Raw = formatBody(clone.Data)
	} else {
		clone.Raw = patchName(s.Raw, name)
	}
	return clone
}

// Header returns the secret's body text: the original text when available,
// otherwise a canonical rendering of Data.
func (s *Secret) Header() string {
	if strings.TrimSpace(s.Raw) != "" {
		return s.Raw
	}
	return formatBody(s.Data)
}

type SecretManager struct {
	Config      *config.ConfigType
	UserConfig  *config.UserConfigType
	Filehandler *filehandler.FileHandler
	index       *map[string]string
}

type Vars struct {
	Local map[string]string
	Env   map[string]string
}

func NewSecretManager(config *config.ConfigType, userConfig *config.UserConfigType, filehandler *filehandler.FileHandler) *SecretManager {
	return &SecretManager{Config: config, UserConfig: userConfig, Filehandler: filehandler}
}

func sanitizeIDString(id string) string {
	re := regexp.MustCompile(`[^\w+\-/@.]`)
	return re.ReplaceAllString(id, "-")
}

func (d *SecretManager) SanitizeID(id string) string {
	return sanitizeIDString(id)
}

// nonAlnumRe matches runs of characters that are not part of a lowercase
// filename (letters, digits, underscore, hyphen), collapsing them to a hyphen.
var nonAlnumRe = regexp.MustCompile(`[^a-z0-9_-]+`)

var validNameRe = regexp.MustCompile(`^[A-Za-z0-9_-]+$`)

func isValidNamePart(s string) bool {
	if len(s) == 0 || len(s) > maxFilenameLen {
		return false
	}
	return validNameRe.MatchString(s)
}

func IsValidKey(key string) bool {
	if key == "" {
		return false
	}
	// FullID is absolute ("/a/b"), but __name is relative ("a/b" or "c");
	// accept both by trimming a single leading "/" before validating parts.
	if strings.HasPrefix(key, "/") {
		key = strings.TrimPrefix(key, "/")
		if key == "" {
			return false
		}
	}
	for _, p := range strings.Split(key, "/") {
		if !isValidNamePart(p) {
			return false
		}
	}
	return true
}

func isValidKey(key string) bool { return IsValidKey(key) }

// CanonicalID ensures a fullID is absolute with leading "/" and cleaned.
func CanonicalID(id string) string {
	if id == "" {
		return "/"
	}
	if !strings.HasPrefix(id, "/") {
		id = "/" + id
	}
	return filepath.Clean(id)
}

// relFromFullID returns the uid-relative path (no leading "/") for a fullID.
func relFromFullID(fullID string) string {
	return strings.TrimPrefix(fullID, "/")
}

// normalizeFilename sanitizes a secret name into a lowercase kebab-case file
// base name: it lowercases, collapses non-alphanumeric runs to single hyphens,
// trims edge hyphens, and caps the length so the resulting path stays portable.
func normalizeFilename(name string) string {
	s := strings.ToLower(name)
	s = nonAlnumRe.ReplaceAllString(s, "-")
	s = strings.Trim(s, "-")
	if s == "" {
		s = "secret"
	}
	if len(s) > maxFilenameLen {
		s = s[:maxFilenameLen]
		s = strings.Trim(s, "-")
		if s == "" {
			s = "secret"
		}
	}
	return s
}

func (d *SecretManager) ParseRawValue(value string) (*Secret, error) {
	body, payload := splitBody(value)

	data, legacy, err := parseBody(body)
	if err != nil {
		return nil, errors.New("invalid body: " + err.Error())
	}

	name := data[keyName]
	if name == "" {
		// Fall back to __id when reindexing legacy files: use it as __name.
		name = data[keyLegacyID]
	}
	if name == "" {
		return nil, errors.New("invalid: missing or invalid '__name'")
	}
	if !isValidKey(name) {
		return nil, fmt.Errorf("invalid '__name' %q: each part must be a valid name", name)
	}
	data[keyName] = name
	delete(data, keyLegacyID)

	secret := &Secret{Data: data, Payload: payload, legacy: legacy}
	if legacy {
		// Legacy YAML is converted to canonical text so the next write
		// upgrades the file; there is no original KEY=VALUE text to keep.
		secret.Raw = formatBody(data)
	} else {
		secret.Raw = body
	}
	return secret, nil
}

func (d *SecretManager) ValidateTemplates(secret *Secret) error {
	for k, v := range secret.Data {
		if _, err := template.New("").Option("missingkey=zero").Parse(v); err != nil {
			return fmt.Errorf("invalid template in field %q: %w", k, err)
		}
	}
	return nil
}

func indexOf(lines []string, target string, offset int) int {
	for i := offset; i < len(lines); i++ {
		if lines[i] == target {
			return i
		}
	}
	return -1
}

func (d *SecretManager) FormatValue(value *Secret) (string, error) {
	if value == nil {
		return "", errors.New("value is nil")
	}

	body := value.Header()
	if value.Payload != "" {
		if body != "" && !strings.HasSuffix(body, "\n") {
			body += "\n"
		}
		return body + bodySeparator + "\n" + value.Payload, nil
	}
	return body, nil
}

func (d *SecretManager) EncryptData(data string, recipients []string) (string, error) {
	if len(recipients) == 0 {
		return "", errors.New("no recipient is added")
	}

	args := []string{"-a"}
	for _, recipient := range recipients {
		args = append(args, "-r", recipient)
	}

	cmd := exec.Command("age", args...)
	cmd.Stdin = strings.NewReader(data)

	output, err := cmd.Output()
	if err != nil {
		return "", errors.New("failed to encrypt data: " + err.Error())
	}

	return string(output), nil
}

func (d *SecretManager) DecryptData(data string) (string, error) {
	var cmd *exec.Cmd
	if command := d.Config.DecryptCommand; len(command) > 0 {
		cmd = exec.Command(command[0], command[1:]...)
		cmd.Stderr = os.Stderr
	} else {
		if d.Config.Identities == "" {
			return "", errors.New("no identities file provided")
		}
		cmd = exec.Command("age", "--decrypt", "-i", d.Config.Identities)
	}
	cmd.Stdin = strings.NewReader(data)

	output, err := cmd.Output()
	if err != nil {
		return "", errors.New("failed to decrypt data: " + err.Error())
	}

	return string(output), nil
}

func (d *SecretManager) LoadValue(encrypted string) (*Secret, error) {
	value, err := d.DecryptData(encrypted)
	if err != nil {
		return nil, err
	}
	return d.ParseRawValue(value)
}

func (d *SecretManager) ListSecretFiles(prefix string) ([]string, error) {
	files, err := d.Filehandler.ListFiles(filepath.Join(d.Config.DataDir, prefix), d.Config.DataDir)
	if err != nil {
		return nil, err
	}

	result := make([]string, 0, len(files))
	for _, file := range files {
		file = strings.ReplaceAll(file, "\\", "/")
		result = append(result, file)
	}
	return result, nil
}

func (d *SecretManager) ListItems(prefix string) map[string]*Secret {
	secrets := make(map[string]*Secret)
	files, err := d.ListSecretFiles(prefix)
	if err != nil {
		if d.Config.Debug {
			log.Printf("Error listing files: %v\n", err)
		}
		return secrets
	}

	for _, file := range files {
		if !strings.HasSuffix(file, d.Config.EnvSuffix) {
			continue
		}
		if filepath.Join(d.Config.DataDir, file) == d.Config.IndexFile {
			continue
		}
		value, err := d.Filehandler.ReadFile(filepath.Join(d.Config.DataDir, file))
		if err != nil {
			if d.Config.Debug {
				log.Printf("Error reading file %s: %v\n", file, err)
			}
			continue
		}
		dynamicEnvValue, err := d.LoadValue(value)
		if err != nil {
			if d.Config.Debug {
				log.Printf("Error parsing file %s: %v\n", file, err)
			}
			continue
		}
		uid := strings.TrimSuffix(file, d.Config.EnvSuffix)
		secrets[uid] = dynamicEnvValue
	}
	return secrets
}

func (d *SecretManager) LoadIndex() *map[string]string {
	if d.index != nil {
		return d.index
	}
	index := make(map[string]string)
	d.index = &index
	data, err := d.Filehandler.ReadFile(d.Config.IndexFile)
	if err != nil {
		return d.index
	}
	if decrypted, err := d.DecryptData(data); err != nil {
		if d.Config.Debug {
			log.Printf("Error decrypting index: %v\n", err)
		}
		return d.index
	} else if parsed, err := parseIndex(decrypted); err == nil {
		*d.index = parsed
	} else if err := yaml.Unmarshal([]byte(decrypted), d.index); err != nil {
		return d.index
	}
	return d.index
}

func (d *SecretManager) SaveIndex(index *map[string]string) error {
	d.index = index
	encrypted, err := d.EncryptData(formatIndex(*index), d.UserConfig.GetRecipientsForPath("."))
	if err != nil {
		return err
	}
	return d.Filehandler.WriteFile(d.Config.IndexFile, encrypted)
}
func (d *SecretManager) BuildIndex() error {
	secrets := d.ListItems("")

	index := make(map[string]string)
	used := make(map[string]bool)

	uids := make([]string, 0, len(secrets))
	for uid := range secrets {
		uids = append(uids, uid)
	}
	sort.Strings(uids)

	for _, uid := range uids {
		value := secrets[uid]
		rawName := rawNameOf(value.Data)
		_, hasLegacyID := value.Data[keyLegacyID]
		hasSlash := strings.Contains(rawName, "/")
		fullID := d.fullIDFromUID(uid, rawName)
		name := rawName
		dir := filepath.Dir(fullID)
		relDir := relFromFullID(dir)

		var targetUID string
		obscure := d.UserConfig.GetObscureNamesForPath(relDir)
		if obscure {
			// Keep nanoid-style filenames as-is; migrate readable ones to a nanoid.
			if !isReadableFilename(uid, name) {
				targetUID = uid
			} else {
				nid, err := newNanoid()
				if err != nil {
					return errors.New("failed to generate ID: " + err.Error())
				}
				targetUID = relFromFullID(filepath.Join(dir, nid))
			}
		} else {
			// Reuse an existing readable filename; otherwise assign a unique one.
			if isReadableFilename(uid, name) && !used[uid] {
				targetUID = uid
			} else {
				base := normalizeFilename(filepath.Base(name))
				targetUID = relFromFullID(filepath.Join(dir, base))
				for i := 2; used[targetUID]; i++ {
					targetUID = relFromFullID(filepath.Join(dir, fmt.Sprintf("%s.%d", base, i)))
				}
			}
		}

		used[targetUID] = true

		needsRewrite := hasLegacyID || hasSlash || value.legacy
		if targetUID != uid {
			if err := d.Filehandler.MoveFile(d.GetSecretPath(uid), d.GetSecretPath(targetUID)); err != nil {
				if d.Config.Debug {
					log.Printf("Error migrating %s: %v\n", uid, err)
				}
				targetUID = uid
			} else {
				needsRewrite = true
			}
		}

		if needsRewrite {
			// Rewrite content so __name is relative and legacy fields are dropped.
			data, err := d.FormatValue(value.WithName(filepath.Base(fullID)))
			if err == nil {
				recipients := d.UserConfig.GetRecipientsForPath(relFromFullID(filepath.Dir(fullID)))
				if enc, e := d.EncryptData(data, recipients); e == nil {
					_ = d.Filehandler.WriteFile(d.GetSecretPath(targetUID), enc)
				}
			}
		}

		index[targetUID] = fullID
	}

	return d.SaveIndex(&index)
}

func (d *SecretManager) UpdateIndex(uid string, id string, idFrom string) error {
	index := d.LoadIndex()
	if id == "" {
		delete(*index, uid)
	} else {
		(*index)[uid] = id
	}
	return d.SaveIndex(d.index)
}

func (d *SecretManager) GetSecretUID(key string) (string, error) {
	lookup := key
	if strings.Contains(key, "/") {
		lookup = CanonicalID(key)
	}
	index := d.LoadIndex()
	for iUid, iId := range *index {
		if iId == lookup {
			return iUid, nil
		}
	}
	return "", fmt.Errorf("secret %q not found", key)
}

// fuzzyFullIDMatches reports whether query (relative, no leading "/") matches
// fullID (absolute) under the fuzzy rule: basename (last part) must match
// exactly, and each remaining query part must appear in order as a subsequence
// of the target's ancestor parts.
func fuzzyFullIDMatches(query string, fullID string) bool {
	q := strings.Split(strings.Trim(query, "/"), "/")
	t := strings.Split(strings.TrimPrefix(fullID, "/"), "/")
	if len(q) == 0 || len(q) > len(t) {
		return false
	}
	if q[len(q)-1] != t[len(t)-1] {
		return false
	}
	qi := 0
	for i := 0; i < len(t)-1 && qi < len(q)-1; i++ {
		if t[i] == q[qi] {
			qi++
		}
	}
	return qi == len(q)-1
}

// ResolveKeys resolves a key to the set of matching fullIDs. It follows the
// same rules as ResolveKey but never errors on multiple matches; instead it
// returns all of them. A leading "/" requires an exact match against an index
// value (unless it carries glob wildcards, in which case it is a rooted glob);
// otherwise the key is a fuzzy subsequence query. A key may also use glob
// wildcards ("*", "?", "["), where "*" matches within a single path segment and
// never crosses "/". It returns a not-found error when nothing matches.
func (d *SecretManager) ResolveKeys(key string) ([]string, error) {
	if !ContainsGlob(key) && strings.HasPrefix(key, "/") {
		lookup := CanonicalID(key)
		if _, err := d.GetSecretUID(lookup); err != nil {
			return nil, fmt.Errorf("secret %q not found", key)
		}
		return []string{lookup}, nil
	}
	index := d.LoadIndex()
	var matches []string
	for _, id := range *index {
		if matchID(key, id) {
			matches = append(matches, id)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("secret %q not found", key)
	}
	sort.Strings(matches)
	return matches, nil
}

// ResolveKey resolves a key to a fullID. If key starts with "/" it must be an
// exact match against an index value. Otherwise it is a fuzzy match (see
// fuzzyFullIDMatches). Returns not-found error for 0 matches, or an ambiguous
// error (containing the word "ambiguous") for multiple matches.
func (d *SecretManager) ResolveKey(key string) (string, error) {
	matches, err := d.ResolveKeys(key)
	if err != nil {
		return "", err
	}
	if len(matches) > 1 {
		return "", fmt.Errorf("ambiguous key %q matches %d keys: %s", key, len(matches), strings.Join(matches, ", "))
	}
	return matches[0], nil
}

// ResolveFilterKeys resolves multiple filters (same rules as key lookup, but
// allowing multiple results, including glob wildcards) into a sorted, deduped
// list of fullIDs. A filter matching zero secrets is an error.
func (d *SecretManager) ResolveFilterKeys(filters ...string) ([]string, error) {
	seen := make(map[string]bool)
	var out []string
	for _, f := range filters {
		ids, err := d.ResolveKeys(f)
		if err != nil {
			return nil, err
		}
		for _, id := range ids {
			if !seen[id] {
				seen[id] = true
				out = append(out, id)
			}
		}
	}
	sort.Strings(out)
	return out, nil
}

func (d *SecretManager) GetOrCreateSecretUID(key string) (string, error) {
	uid, err := d.GetSecretUID(key)
	if err == nil {
		return uid, nil
	}

	if d.UserConfig.GetObscureNamesForPath(relFromFullID(filepath.Dir(key))) {
		nid, err := newNanoid()
		if err != nil {
			return "", errors.New("failed to generate ID: " + err.Error())
		}
		return relFromFullID(filepath.Join(filepath.Dir(key), nid)), nil
	}

	index := d.LoadIndex()
	return d.uniqueReadableUID(key, index, ""), nil
}

func (d *SecretManager) GetSecretPath(uid string) string {
	path := filepath.Join(d.Config.DataDir, uid+d.Config.EnvSuffix)
	return path
}

func (d *SecretManager) GetSecret(key string) (*Secret, error) {
	uid, err := d.GetSecretUID(key)
	if err != nil {
		return nil, err
	}
	path := d.GetSecretPath(uid)
	data, err := d.Filehandler.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dynamicEnvValue, err := d.LoadValue(data)
	if err != nil {
		return nil, err
	}
	return dynamicEnvValue, err
}

// fullIDFromUID reconstructs the full id from a file's location (uid, relative
// to the data dir) and the name stored inside it. FullIDs are always absolute.
func (d *SecretManager) fullIDFromUID(uid string, name string) string {
	return CanonicalID(filepath.Join(filepath.Dir(uid), name))
}

// rawNameOf returns the stored name of a secret from its __name field.
func rawNameOf(data map[string]string) string {
	return data[keyName]
}

// isReadableFilename reports whether a secret's on-disk uid is already a
// readable (name-based) filename for the given secret name, i.e. either the
// normalized name or the normalized name with a ".N" uniqueness suffix.
// name is the relative __name and may contain "/" for sub-paths.
func isReadableFilename(uid string, name string) bool {
	norm := normalizeFilename(filepath.Base(name))
	base := filepath.Base(uid)
	if base == norm {
		return true
	}
	if strings.HasPrefix(base, norm+".") {
		suffix := strings.TrimPrefix(base, norm+".")
		if n, err := strconv.Atoi(suffix); err == nil && n >= 2 {
			return true
		}
	}
	return false
}

// uniqueReadableUID returns a unique uid (no leading "/") for a secret in readable
// mode, derived from its absolute fullID. It prefers a name with a ".N" suffix
// to avoid colliding with uids already present in the index, excluding excludeUID.
func (d *SecretManager) uniqueReadableUID(fullID string, index *map[string]string, excludeUID string) string {
	dir := filepath.Dir(fullID)
	base := normalizeFilename(filepath.Base(fullID))
	candidate := filepath.Join(dir, base)
	candidate = relFromFullID(candidate)
	excludeUID = relFromFullID(excludeUID)
	for i := 2; ; i++ {
		if candidate != excludeUID {
			if _, exists := (*index)[candidate]; !exists {
				break
			}
		}
		candidate = filepath.Join(dir, fmt.Sprintf("%s.%d", base, i))
		candidate = relFromFullID(candidate)
	}
	return candidate
}

func (d *SecretManager) SetSecret(oldID string, value *Secret) error {
	if value == nil {
		return errors.New("value is nil")
	}

	rawName := value.Data[keyName]
	if rawName == "" {
		return errors.New("invalid: missing or invalid '__name'")
	}
	if !isValidKey(rawName) {
		return fmt.Errorf("invalid '__name' %q: each part must be a valid name", rawName)
	}
	if !isValidKey(oldID) {
		return fmt.Errorf("invalid id %q: each part must be a valid name", oldID)
	}
	oldID = CanonicalID(oldID)
	// __name is always the relative name (may contain "/" for sub-paths);
	// it is mirrored to directories relative to the old id's directory.
	fullID := CanonicalID(filepath.Join(filepath.Dir(oldID), rawName))
	if !isValidKey(fullID) {
		return fmt.Errorf("invalid id %q: each part must be a valid name", fullID)
	}

	if oldID != fullID {
		// Renaming: check if target key already exists
		index := d.LoadIndex()
		for _, id := range *index {
			if id == fullID {
				return fmt.Errorf("secret %q already exists", fullID)
			}
		}
	}

	uid, err := d.GetOrCreateSecretUID(oldID)
	if err != nil {
		return err
	}

	// Place the file under dirname(fullID), keeping the nanoid in obscure mode
	// or using a unique name-based filename otherwise. UIDs are stored without leading "/".
	var targetUID string
	if d.UserConfig.GetObscureNamesForPath(relFromFullID(filepath.Dir(fullID))) {
		targetUID = relFromFullID(filepath.Join(filepath.Dir(fullID), filepath.Base(uid)))
	} else if oldID == fullID {
		// Updating an existing secret: keep its current uid.
		targetUID = relFromFullID(uid)
		if targetUID == "" {
			targetUID = uid
		}
	} else {
		// Renaming (or a new secret whose name collides): derive a unique uid,
		// excluding the file currently being replaced.
		index := d.LoadIndex()
		targetUID = d.uniqueReadableUID(fullID, index, uid)
	}

	// Store only the name inside the file, not the full path, without
	// disturbing the rest of the user's text.
	data, err := d.FormatValue(value.WithName(filepath.Base(fullID)))
	if err != nil {
		return err
	}

	recipients := d.UserConfig.GetRecipientsForPath(relFromFullID(filepath.Dir(fullID)))
	encrypted, err := d.EncryptData(data, recipients)
	if err != nil {
		return err
	}

	if err := d.Filehandler.WriteFile(d.GetSecretPath(targetUID), encrypted); err != nil {
		return err
	}

	if targetUID != uid {
		if err := d.Filehandler.DeleteFile(d.GetSecretPath(uid)); err != nil {
			return err
		}
	}

	index := d.LoadIndex()
	delete(*index, uid)
	(*index)[targetUID] = fullID
	return d.SaveIndex(d.index)
}

func (d *SecretManager) DeleteSecret(key string) error {
	uid, err := d.GetSecretUID(key)
	if err != nil {
		return err
	}
	path := d.GetSecretPath(uid)
	err = d.Filehandler.DeleteFile(path)
	if err != nil {
		return err
	}
	return d.UpdateIndex(uid, "", key)
}

func (d *SecretManager) ListSecrets() ([]string, error) {
	index := d.LoadIndex()
	keys := make([]string, 0, len(*index))
	for _, iId := range *index {
		keys = append(keys, iId)
	}
	return keys, nil
}

func (d *SecretManager) ParseSecret(key string) (*Vars, error) {
	parsed, err := d.GetSecret(key)
	if err != nil {
		return nil, errors.New("data not found: " + key)
	}

	result := Vars{Local: make(map[string]string), Env: make(map[string]string)}

	for k, v := range parsed.Data {
		if strings.HasPrefix(k, "__") {
			continue
		}
		if strings.HasPrefix(k, "_") {
			result.Local[k] = v
		} else {
			result.Env[k] = v
		}
	}

	for k, v := range result.Env {
		result.Env[k] = resolveVariables(v, result.Local)
	}

	return &result, nil
}

// varRefRe matches shell-style "$NAME" or "${NAME}" references.
var varRefRe = regexp.MustCompile(`\$(?:\{([A-Za-z_][A-Za-z0-9_]*)\}|([A-Za-z_][A-Za-z0-9_]*))`)

// resolveVariables expands variable references in value using the provided
// local variables. Both the template syntax "{{._name}}" and the shell-like
// syntax "$name" / "${name}" are supported; unknown "$" references are left
// untouched so values like "$HOME" pass through unchanged.
func resolveVariables(value string, local map[string]string) string {
	tmpl := template.New("").
		Option("missingkey=zero")
	tmpl, err := tmpl.Parse(value)
	if err != nil {
		return value
	}
	var sb strings.Builder
	if err := tmpl.Execute(&sb, local); err != nil {
		return value
	}
	return varRefRe.ReplaceAllStringFunc(sb.String(), func(ref string) string {
		m := varRefRe.FindStringSubmatch(ref)
		name := m[1]
		if name == "" {
			name = m[2]
		}
		if v, ok := local[name]; ok {
			return v
		}
		return ref
	})
}

func (d *SecretManager) GetSecrets(keys []string) map[string]string {
	secrets := make(map[string]string)
	for _, key := range keys {
		parsed, err := d.ParseSecret(key)
		if err != nil {
			if d.Config.Debug {
				log.Printf("Error parsing secret %s: %v\n", key, err)
			}
			continue
		}
		for k, v := range parsed.Env {
			secrets[k] = v
		}
	}
	return secrets
}

// verifyDecryptCommand checks that the decrypt command can read data encrypted
// to the global recipients, since the identity itself may not be readable.
func (d *SecretManager) verifyDecryptCommand() error {
	const probe = "pw-probe"
	encrypted, err := d.EncryptData(probe, d.UserConfig.GetRecipientsForPath("."))
	if err != nil {
		return fmt.Errorf("failed to verify decrypt command: %w", err)
	}
	decrypted, err := d.DecryptData(encrypted)
	if err != nil {
		return fmt.Errorf("failed to verify decrypt command: %w", err)
	}
	if decrypted != probe {
		return errors.New("failed to verify decrypt command: unexpected output")
	}
	return nil
}

func (d *SecretManager) VerifyIdentities() error {
	if len(d.Config.DecryptCommand) > 0 {
		return d.verifyDecryptCommand()
	}

	cmd := exec.Command("age-keygen", "-y", d.Config.Identities)
	output, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("failed to verify identities: %w", err)
	}

	identities := strings.Split(strings.TrimSpace(string(output)), "\n")
	recipients := d.UserConfig.GetRecipientsForPath(".")

	for _, identity := range identities {
		for _, recipient := range recipients {
			if identity == recipient {
				return nil
			}
		}
	}

	return errors.New("no matching identity found in recipients")
}

// ReencryptTargets returns the sorted list of fullIDs that would be
// re-encrypted for the given filters, without modifying any files. With no
// filters it returns every secret. A filter matching zero secrets is an error.
func (d *SecretManager) ReencryptTargets(filters ...string) ([]string, error) {
	secrets := d.ListItems("")
	matched := make(map[string]bool)
	matchedCount := make(map[string]int)
	for _, f := range filters {
		matchedCount[f] = 0
	}
	for uid, value := range secrets {
		fullID := d.fullIDFromUID(uid, rawNameOf(value.Data))
		if len(filters) == 0 {
			matched[fullID] = true
			continue
		}
		for _, f := range filters {
			if matchID(f, fullID) {
				matched[fullID] = true
				matchedCount[f]++
			}
		}
	}
	for _, f := range filters {
		if matchedCount[f] == 0 {
			return nil, fmt.Errorf("secret %q not found", f)
		}
	}
	targets := make([]string, 0, len(matched))
	for id := range matched {
		targets = append(targets, id)
	}
	sort.Strings(targets)
	return targets, nil
}

// ContainsGlob reports whether s contains glob metacharacters.
func ContainsGlob(s string) bool {
	return strings.ContainsAny(s, "*?[")
}

// matchID reports whether fullID matches the filter. A filter containing glob
// metacharacters ("*", "?", "[") is treated as a glob. Within a single path
// segment, "*" matches any run of characters and never crosses a "/"; the "**"
// segment matches zero or more path segments, so it can span across "/"
// (e.g. "x/**" matches /x, /x/y and /x/y/z). A leading "/" anchors the pattern
// at the root and may still carry wildcards. Without glob characters, a leading
// "/" requires an exact match, and a bare filter is a fuzzy subsequence match.
func matchID(filter, fullID string) bool {
	if ContainsGlob(filter) {
		pat := strings.TrimPrefix(filter, "/")
		matchStr := strings.TrimPrefix(fullID, "/")
		return globMatch(pat, matchStr)
	}
	if strings.HasPrefix(filter, "/") {
		return fullID == CanonicalID(filter)
	}
	return fuzzyFullIDMatches(filter, fullID)
}

// globMatch reports whether path (a secret id without a leading "/") matches the
// glob pattern (also without a leading "/"). It uses path.Match per segment
// and treats a "**" segment as matching zero or more remaining segments.
func globMatch(pattern, path string) bool {
	return globMatchSegs(splitPath(pattern), splitPath(path))
}

func splitPath(s string) []string {
	if s == "" {
		return nil
	}
	return strings.Split(s, "/")
}

func globMatchSegs(pat, path []string) bool {
	if len(pat) == 0 {
		return len(path) == 0
	}
	if pat[0] == "**" {
		// "**" matches zero or more remaining segments.
		for i := 0; i <= len(path); i++ {
			if globMatchSegs(pat[1:], path[i:]) {
				return true
			}
		}
		return false
	}
	if len(path) == 0 {
		return false
	}
	ok, err := pathpkg.Match(pat[0], path[0])
	if err != nil || !ok {
		return false
	}
	return globMatchSegs(pat[1:], path[1:])
}

// ReencryptAll re-encrypts secrets with the current per-folder recipients. With
// no filters it re-encrypts everything; otherwise only the secrets matching the
// filters (same rules as key lookup, but allowing multiple results) are
// re-encrypted. It returns the fullIDs that were re-encrypted.
func (d *SecretManager) ReencryptAll(filters ...string) ([]string, error) {
	if err := d.VerifyIdentities(); err != nil {
		return nil, err
	}

	targets, err := d.ReencryptTargets(filters...)
	if err != nil {
		return nil, err
	}

	secrets := d.ListItems("")
	targetSet := make(map[string]bool, len(targets))
	for _, t := range targets {
		targetSet[t] = true
	}
	for uid, value := range secrets {
		fullID := d.fullIDFromUID(uid, rawNameOf(value.Data))
		if !targetSet[fullID] {
			continue
		}
		if err := d.SetSecret(fullID, value); err != nil {
			return nil, err
		}
	}
	return targets, nil
}

func (d *SecretManager) ExportTree(outDir string, prefix string) ([]string, error) {
	fs := filehandler.NewFileHandler(outDir, d.Config.Debug)
	if prefix == "" {
		// An empty prefix means "everything"; normalize it so the paths below
		// can be made relative to the vault root.
		prefix = "/"
	}
	secrets := d.ListItems(prefix)
	fmt.Println("Loaded", len(secrets), "files")
	keys := make([]string, 0, len(secrets))
	for uid, value := range secrets {
		fullID := d.fullIDFromUID(uid, value.Data[keyName])
		keys = append(keys, fullID)
		path, err := filepath.Rel(prefix, fullID)
		path = strings.ReplaceAll(path, "\\", "/")
		if err != nil || strings.HasPrefix(path, "..") {
			return nil, fmt.Errorf("failed to get relative path: %w", err)
		}

		// Export stores only the name; the path is implied by the file location.
		output, err := d.FormatValue(value.WithName(filepath.Base(fullID)))
		if err != nil {
			return nil, fmt.Errorf("failed to format value: %w", err)
		}

		err = fs.WriteFile(path, output)
		if err != nil {
			return nil, fmt.Errorf("failed to write file: %w", err)
		}
	}
	return keys, nil
}

func (d *SecretManager) ImportTree(inDir string, prefix string, conflict string) ([]string, error) {
	fs := filehandler.NewFileHandler(inDir, d.Config.Debug)
	files, err := fs.ListFiles("", "")
	if err != nil {
		return nil, fmt.Errorf("failed to list files: %w", err)
	}
	fmt.Println("Loaded", len(files), "files")
	keys := make([]string, 0, len(files))
	skipped := make([]string, 0)
	for _, file := range files {
		value, err := fs.ReadFile(file)
		if err != nil {
			return nil, fmt.Errorf("failed to read file: %w", err)
		}

		secret, err := d.ParseRawValue(value)
		if err != nil {
			// The file is not a pw secret (no __name). Fall back to reading its
			// body and derive the name from its path.
			body, payload := splitBody(value)
			data, legacy, perr := parseBody(body)
			if perr != nil {
				return nil, fmt.Errorf("failed to parse file: %w", perr)
			}
			if legacy {
				secret = &Secret{Data: data, Payload: payload}
			} else {
				secret = &Secret{Raw: body, Data: data, Payload: payload}
			}
		}

		if err := d.ValidateTemplates(secret); err != nil {
			fmt.Printf("Skipping %q (invalid template: %v)\n", file, err)
			skipped = append(skipped, file)
			continue
		}

		id := strings.ReplaceAll(file, "\\", "/")
		id = strings.TrimSuffix(id, d.Config.EnvSuffix)
		sanitizedID := d.SanitizeID(id)
		// __name is the relative name (basename); the full id is sanitizedID.
		secret.Data["__name"] = filepath.Base(sanitizedID)

		existing, err := d.GetSecret(sanitizedID)
		if err == nil {
			existingFormatted, _ := d.FormatValue(existing)
			newFormatted, _ := d.FormatValue(secret)
			if existingFormatted == newFormatted {
				fmt.Printf("Warning: %q has identical data, skipping\n", sanitizedID)
				continue
			}

			switch conflict {
			case "abort":
				return nil, fmt.Errorf("secret %q already exists, use --conflict skip or overwrite", sanitizedID)
			case "skip":
				fmt.Printf("Skipping %q (already exists)\n", sanitizedID)
				continue
			case "overwrite":
			default:
				return nil, fmt.Errorf("invalid --conflict value: %q (must be abort, skip, or overwrite)", conflict)
			}
		}

		err = d.SetSecret(sanitizedID, secret)
		if err != nil {
			return nil, fmt.Errorf("failed to set secret: %w", err)
		}
		keys = append(keys, sanitizedID)
	}
	if len(skipped) > 0 {
		fmt.Printf("Skipped %d file(s) due to invalid templates: %v\n", len(skipped), skipped)
	}
	return keys, nil
}
