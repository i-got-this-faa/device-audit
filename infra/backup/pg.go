package backup

import (
	"bytes"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// pgEnvironment turns a database URL into libpq variables so the password
// never appears in a process argument list.
func pgEnvironment(databaseURL string) ([]string, error) {
	parsed, err := url.Parse(databaseURL)
	if err != nil {
		return nil, errors.New("database URL is malformed")
	}
	if parsed.Scheme != "postgres" && parsed.Scheme != "postgresql" {
		return nil, errors.New("database URL must use the postgres scheme")
	}
	environment := map[string]string{}
	if host := parsed.Hostname(); host != "" {
		environment["PGHOST"] = host
	}
	if port := parsed.Port(); port != "" {
		environment["PGPORT"] = port
	}
	if parsed.User != nil {
		environment["PGUSER"] = parsed.User.Username()
		if password, ok := parsed.User.Password(); ok {
			environment["PGPASSWORD"] = password
		}
	}
	if name := strings.TrimPrefix(parsed.Path, "/"); name != "" {
		environment["PGDATABASE"] = name
	}
	allowed := map[string]string{"sslmode": "PGSSLMODE", "sslrootcert": "PGSSLROOTCERT", "sslcert": "PGSSLCERT", "sslkey": "PGSSLKEY", "host": "PGHOST", "connect_timeout": "PGCONNECT_TIMEOUT"}
	for key, values := range parsed.Query() {
		variable, ok := allowed[key]
		if !ok || len(values) != 1 {
			return nil, fmt.Errorf("database URL parameter %q is not supported by the backup tool", key)
		}
		environment[variable] = values[0]
	}
	if environment["PGDATABASE"] == "" {
		return nil, errors.New("database URL must name a database")
	}
	var result []string
	for _, entry := range os.Environ() {
		if !strings.HasPrefix(entry, "PG") {
			result = append(result, entry)
		}
	}
	for key, value := range environment {
		result = append(result, key+"="+value)
	}
	return result, nil
}

func pgBinary(dir, name string) (string, error) {
	if dir != "" {
		path := filepath.Join(dir, name)
		if _, err := os.Stat(path); err != nil {
			return "", fmt.Errorf("%s: %w", name, err)
		}
		return path, nil
	}
	path, err := exec.LookPath(name)
	if err != nil {
		return "", fmt.Errorf("%s not found: install the PostgreSQL client tools or set --pg-bin-dir", name)
	}
	return path, nil
}

// tailBuffer keeps the end of a tool's stderr for an error message.
type tailBuffer struct{ data []byte }

func (t *tailBuffer) Write(p []byte) (int, error) {
	t.data = append(t.data, p...)
	if len(t.data) > 4096 {
		t.data = t.data[len(t.data)-4096:]
	}
	return len(p), nil
}

func (t *tailBuffer) String() string {
	return strings.TrimSpace(string(bytes.ToValidUTF8(t.data, nil)))
}

func runPG(ctx context.Context, binary string, args []string, environment []string, stdin io.Reader, stdout io.Writer) error {
	command := exec.CommandContext(ctx, binary, args...)
	command.Env = environment
	command.Stdin = stdin
	command.Stdout = stdout
	var stderr tailBuffer
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		return fmt.Errorf("%s failed: %w: %s", filepath.Base(binary), err, stderr.String())
	}
	return nil
}

// emptyDatabase refuses a restore target that already holds anything.
func emptyDatabase(ctx context.Context, db *sql.DB) error {
	var objects int
	if err := db.QueryRowContext(ctx, `SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		WHERE n.nspname NOT IN ('information_schema') AND n.nspname NOT LIKE 'pg\_%' AND c.relkind IN ('r', 'p', 'S', 'v', 'm', 'f')`).Scan(&objects); err != nil {
		return fmt.Errorf("inspect restore target: %w", err)
	}
	if objects != 0 {
		return fmt.Errorf("restore target is not empty (%d existing objects): a restore never overwrites a database; create a new empty one", objects)
	}
	return nil
}

func isPGError(err error) bool {
	var pgError *pgconn.PgError
	return errors.As(err, &pgError)
}
