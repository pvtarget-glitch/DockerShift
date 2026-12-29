use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Db {
    PostgreSql,
    Mysql,
    MariaDb,
    Redis,
    Valkey,
    Mongo,
}
pub fn detect(image: &str) -> Option<Db> {
    let repo = image
        .split('@')
        .next()?
        .rsplit('/')
        .next()?
        .split(':')
        .next()?;
    Some(match repo {
        "postgres" | "postgis" | "pgvector" => Db::PostgreSql,
        "mysql" => Db::Mysql,
        "mariadb" => Db::MariaDb,
        "redis" => Db::Redis,
        "valkey" => Db::Valkey,
        "mongo" => Db::Mongo,
        _ => return None,
    })
}
// Resolve *_FILE inside the selected DB container; no credential leaves it.
// Never put passwords in docker exec argv or a string logged on the controller.
pub fn db_script(db: Db, restore: bool) -> String {
    let body = match db {
        Db::PostgreSql => {
            let cmd = if restore {
                r#"pg_restore --exit-on-error --clean --if-exists --no-owner -U "$u" -d "$d""#
            } else {
                r#"pg_dump -Fc -U "$u" -d "$d""#
            };
            return format!(
                r#"{VAL}u=$(val "${{POSTGRES_USER:-}}" "${{POSTGRES_USER_FILE:-}}"); u=${{u:-postgres}}; d=$(val "${{POSTGRES_DB:-}}" "${{POSTGRES_DB_FILE:-}}"); d=${{d:-$u}}; PGPASSWORD=$(val "${{POSTGRES_PASSWORD:-}}" "${{POSTGRES_PASSWORD_FILE:-}}"); export PGPASSWORD; exec {cmd}"#
            );
        }
        Db::Mysql | Db::MariaDb => {
            let tool = match (db, restore) {
                (Db::MariaDb, true) => "mariadb",
                (Db::MariaDb, false) => "mariadb-dump",
                (_, true) => "mysql",
                _ => "mysqldump",
            };
            let args = if restore {
                ""
            } else {
                " --single-transaction --routines --events --triggers"
            };
            return format!(
                r#"{VAL}d=$(val "${{MARIADB_DATABASE:-${{MYSQL_DATABASE:-}}}}" "${{MARIADB_DATABASE_FILE:-${{MYSQL_DATABASE_FILE:-}}}}"); test -n "$d"; u=$(val "${{MARIADB_USER:-${{MYSQL_USER:-}}}}" "${{MARIADB_USER_FILE:-${{MYSQL_USER_FILE:-}}}}"); if test -n "$u"; then MYSQL_PWD=$(val "${{MARIADB_PASSWORD:-${{MYSQL_PASSWORD:-}}}}" "${{MARIADB_PASSWORD_FILE:-${{MYSQL_PASSWORD_FILE:-}}}}"); else u=root; MYSQL_PWD=$(val "${{MARIADB_ROOT_PASSWORD:-${{MYSQL_ROOT_PASSWORD:-}}}}" "${{MARIADB_ROOT_PASSWORD_FILE:-${{MYSQL_ROOT_PASSWORD_FILE:-}}}}"); fi; export MYSQL_PWD; exec {tool}{args} --protocol=tcp --host=127.0.0.1 --user="$u" -- "$d""#
            );
        }
        // Redis operations require both host and container scope; see redis::dump.
        Db::Redis | Db::Valkey => "exit 2",
        Db::Mongo => {
            if restore {
                r#"if test -n "$u"; then mongorestore --config="$p/config" --username="$u" --authenticationDatabase=admin --gzip --archive --stopOnError; else mongorestore --gzip --archive --stopOnError; fi"#
            } else {
                r#"if test -n "$u"; then mongodump --config="$p/config" --username="$u" --authenticationDatabase=admin --gzip --archive; else mongodump --gzip --archive; fi"#
            }
        }
    };
    if db == Db::Mongo {
        format!(
            r#"{VAL}u=$(val "${{MONGO_INITDB_ROOT_USERNAME:-}}" "${{MONGO_INITDB_ROOT_USERNAME_FILE:-}}"); if test -n "$u"; then pw=$(val "${{MONGO_INITDB_ROOT_PASSWORD:-}}" "${{MONGO_INITDB_ROOT_PASSWORD_FILE:-}}"); case "$pw" in *[[:cntrl:]]*) exit 7;; esac; umask 077; p=$(mktemp -d); trap 'rm -rf -- "$p"' EXIT; printf 'password: "%s"\n' "$(printf %s "$pw" | sed 's/\\/\\\\/g;s/"/\\"/g')" > "$p/config"; unset pw; fi; {body}"#
        )
    } else {
        format!("{VAL}{body}")
    }
}
const VAL: &str = r#"val(){ if test -n "$2"; then cat -- "$2"; else printf '%s' "$1"; fi; }; "#;
