package validator

import (
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
)

var (
	safeDBIdentRe     = regexp.MustCompile(`^[a-zA-Z0-9_$-]+$`)
	safeFormatRe      = regexp.MustCompile(`^[a-zA-Z0-9_]+$`)
	sqlDangerousRe    = regexp.MustCompile(`(?i)\b(INTO\s+OUTFILE|INTO\s+DUMPFILE|LOAD_FILE|INSERT|UPDATE|DELETE|REPLACE|DROP|ALTER|CREATE|TRUNCATE|RENAME|GRANT|REVOKE|LOCK\s+TABLES|UNLOCK\s+TABLES|OPTIMIZE|KILL|SHUTDOWN|ATTACH|DETACH|MUTATION)\b`)
	sqlAllowedStartRe = regexp.MustCompile(`(?i)^\s*(SELECT|SHOW|DESCRIBE|DESC|EXPLAIN|WITH)\b`)
)

// ValidateDBIdentifier ensures a database or table name is strictly alphanumeric/underscore.
func ValidateDBIdentifier(name string) error {
	if name == "" || len(name) > 128 {
		return fmt.Errorf("invalid database/table identifier length")
	}
	if !safeDBIdentRe.MatchString(name) {
		return fmt.Errorf("identifier %q contains disallowed characters", name)
	}
	return nil
}

// ValidateClickHouseFormat ensures the FORMAT parameter is a safe identifier (e.g. Native, TabSeparated, JSONEachRow).
func ValidateClickHouseFormat(format string) error {
	if format == "" {
		return nil
	}
	if len(format) > 64 || !safeFormatRe.MatchString(format) {
		return fmt.Errorf("invalid ClickHouse format %q", format)
	}
	return nil
}

// ValidateReadOnlySQL verifies a SQL query is a single read-only statement (defense-in-depth
// alongside engine-level READ ONLY / ClickHouse readonly=1).
func ValidateReadOnlySQL(sql string) error {
	trimmed := strings.TrimSpace(sql)
	if trimmed == "" {
		return fmt.Errorf("empty SQL query")
	}
	if len(trimmed) > 256*1024 {
		return fmt.Errorf("SQL query exceeds maximum size (256KB)")
	}
	// Strip single trailing semicolon
	trimmed = strings.TrimRight(trimmed, "; \t\r\n")

	// Reject multi-statement queries (any remaining semicolon outside quotes)
	if hasUnquotedSemicolon(trimmed) {
		return fmt.Errorf("multiple SQL statements (semicolon) are not allowed")
	}

	// Remove SQL comments before keyword inspection
	cleaned := stripSQLComments(trimmed)
	if !sqlAllowedStartRe.MatchString(cleaned) {
		return fmt.Errorf("only read-only SQL statements (SELECT, SHOW, DESCRIBE, EXPLAIN, WITH) are allowed")
	}
	// Check for mutating keywords outside string literals
	unquoted := stripSQLStringLiterals(cleaned)
	// Allow read-only "SHOW CREATE TABLE/DATABASE/VIEW"
	unquoted = regexp.MustCompile(`(?i)^\s*SHOW\s+CREATE\b`).ReplaceAllString(unquoted, "SHOW_CREATE_RO")
	if m := sqlDangerousRe.FindString(unquoted); m != "" {
		return fmt.Errorf("disallowed SQL keyword %q detected in read-only mode", m)
	}
	return nil
}

// ValidateExportRelativePath ensures an output file path stays strictly inside the local exports/ directory.
func ValidateExportRelativePath(rel string) (string, error) {
	if rel == "" || len(rel) > 256 {
		return "", fmt.Errorf("invalid output_file length")
	}
	if strings.ContainsAny(rel, "\x00\n\r") {
		return "", fmt.Errorf("output_file contains control characters")
	}
	if filepath.IsAbs(rel) || strings.HasPrefix(rel, "/") || strings.HasPrefix(rel, "\\") {
		return "", fmt.Errorf("output_file must be a relative path inside exports/ (e.g. 'mysql/xtwin.sql.gz')")
	}
	cleaned := filepath.Clean(rel)
	if cleaned == "." || cleaned == ".." || strings.HasPrefix(cleaned, ".."+string(filepath.Separator)) || strings.Contains(filepath.ToSlash(cleaned), "../") {
		return "", fmt.Errorf("output_file path traversal '..' is not allowed")
	}
	return cleaned, nil
}

func hasUnquotedSemicolon(s string) bool {
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
		} else if c == '"' && !inSingle {
			inDouble = !inDouble
		} else if c == ';' && !inSingle && !inDouble {
			return true
		}
	}
	return false
}

func stripSQLComments(s string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble) {
			b.WriteByte(c)
			if i+1 < len(s) {
				i++
				b.WriteByte(s[i])
			}
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(c)
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(c)
			continue
		}
		if !inSingle && !inDouble {
			// Line comment --
			if c == '-' && i+1 < len(s) && s[i+1] == '-' {
				for i < len(s) && s[i] != '\n' {
					i++
				}
				b.WriteByte(' ')
				continue
			}
			// Block comment /* ... */
			if c == '/' && i+1 < len(s) && s[i+1] == '*' {
				i += 2
				for i+1 < len(s) && !(s[i] == '*' && s[i+1] == '/') {
					i++
				}
				i++
				b.WriteByte(' ')
				continue
			}
		}
		b.WriteByte(c)
	}
	return b.String()
}

func stripSQLStringLiterals(s string) string {
	var b strings.Builder
	inSingle := false
	inDouble := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c == '\\' && (inSingle || inDouble) {
			i++
			continue
		}
		if c == '\'' && !inDouble {
			inSingle = !inSingle
			b.WriteByte(' ')
			continue
		}
		if c == '"' && !inSingle {
			inDouble = !inDouble
			b.WriteByte(' ')
			continue
		}
		if !inSingle && !inDouble {
			b.WriteByte(c)
		}
	}
	return b.String()
}
