package validator

import "testing"

func TestValidateReadOnlySQL_Allowed(t *testing.T) {
	allowed := []string{
		"SELECT VERSION()",
		"SELECT * FROM metrics.samples WHERE __ts__ >= now() - INTERVAL 7 DAY",
		"SHOW DATABASES;",
		"SHOW CREATE TABLE dboperator.migration_record",
		"SELECT 'delete' AS label, count() FROM system.tables WHERE database = 'metrics'",
		"WITH t AS (SELECT id FROM xtwin.vertex WHERE deleteTime = 0) SELECT count(*) FROM t",
		"DESCRIBE metrics.samples",
	}
	for _, q := range allowed {
		if err := ValidateReadOnlySQL(q); err != nil {
			t.Errorf("expected SQL %q to be allowed, got: %v", q, err)
		}
	}
}

func TestValidateReadOnlySQL_Blocked(t *testing.T) {
	blocked := []string{
		"DROP TABLE metrics.samples",
		"DELETE FROM xtwin.vertex WHERE id = 1",
		"UPDATE xtwin.vertex SET name = 'x'",
		"INSERT INTO test VALUES (1)",
		"ALTER TABLE metrics.samples DELETE WHERE 1=1",
		"TRUNCATE TABLE test",
		"SELECT 1; DROP TABLE users",
		"SELECT * FROM users INTO OUTFILE '/tmp/pwn.txt'",
		"SELECT * FROM users INTO DUMPFILE '/tmp/pwn.bin'",
		"LOCK TABLES xtwin.vertex WRITE",
		"SYSTEM RELOAD DICTIONARIES",
	}
	for _, q := range blocked {
		if err := ValidateReadOnlySQL(q); err == nil {
			t.Errorf("expected SQL %q to be BLOCKED, but it was allowed", q)
		}
	}
}

func TestValidateExportRelativePath(t *testing.T) {
	if _, err := ValidateExportRelativePath("mysql/xtwin.sql.gz"); err != nil {
		t.Errorf("expected valid relative path, got: %v", err)
	}
	bad := []string{"", "/etc/passwd", "../secret.txt", "a/../../b", `C:\Windows\win.ini`}
	for _, p := range bad {
		if _, err := ValidateExportRelativePath(p); err == nil {
			t.Errorf("expected path %q to be BLOCKED", p)
		}
	}
}
