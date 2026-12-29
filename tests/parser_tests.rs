use clap::Parser;
use dockshift::{
    cli::{Action, Cli, Mode},
    config::ssh_config,
    discovery::{
        compose::{parse, Project, VolumeKind},
        database::{db_script, detect, Db},
    },
    engine::preflight::busy,
    ssh::session::{absolute, id, quote, script},
};
use serde_json::json;
use std::process::Command;
fn p() -> Project {
    Project {
        name: "stack".into(),
        root: "/srv/stack".into(),
        files: vec!["compose.yaml".into()],
        status: "running".into(),
    }
}
#[test]
fn compose_db_volumes_are_never_physical_copies() {
    let m=parse(&p(),&json!({"services":{"web":{"image":"web:1","environment":{"APP_TOKEN":"not-for-printing"},"volumes":[{"type":"volume","source":"assets","target":"/assets"}],"ports":[{"published":"8080","target":80}]},"data":{"image":"registry:8443/postgis/postgis:17","volumes":[{"type":"volume","source":"pg","target":"/var/lib/postgresql/data"},{"type":"bind","source":"./raw-pg","target":"/var/lib/postgresql/wal"}]}},"volumes":{"pg":{"name":"stack_pg"},"assets":{"name":"stack_assets"}}})).unwrap();
    assert!(m.warnings.is_empty());
    assert_eq!(m.ports, [8080]);
    assert_eq!(m.db_binds, ["raw-pg"]);
    assert_eq!(
        m.volumes
            .iter()
            .filter(|v| v.kind == VolumeKind::AppData)
            .map(|v| v.name.as_str())
            .collect::<Vec<_>>(),
        ["stack_assets"]
    );
    assert!(!serde_json::to_string(&m)
        .unwrap()
        .contains("not-for-printing"));
}
#[test]
fn ambiguous_storage_and_external_paths_block() {
    for mount in [
        json!({"type":"volume","target":"/data"}),
        json!({"type":"bind","source":"/etc","target":"/data"}),
        json!({"type":"bind","source":"../danger","target":"/data"}),
        json!({"type":"volume","source":"other","target":"/data"}),
    ] {
        let m=parse(&p(),&json!({"services":{"cache":{"image":"redis","volumes":[mount]}},"volumes":{"other":{"external":true}}})).unwrap();
        assert!(!m.warnings.is_empty());
    }
}
#[test]
fn sane_aliases_and_shell_arguments() {
    for v in ["-oX", "foo\nbar", "a;echo", "@x", "u@-o"] {
        assert!(ssh_config::host(v).is_err());
    }
    for v in ["staging", "u@alias", "[::1]"] {
        ssh_config::host(v).unwrap();
    }
    for v in ["/", "/srv/../data", "/srv//a", "/srv/x;foo"] {
        assert!(absolute(v).is_err());
    }
    assert!(id("-q").is_err());
    let arg = "demo 'quoted' \n two";
    let out = Command::new("sh")
        .arg("-c")
        .arg(script("printf %s \"$1\"", &[arg]))
        .output()
        .unwrap();
    assert_eq!(out.stdout, arg.as_bytes());
    assert_eq!(quote(""), "''");
}
#[test]
fn ssh_alias_list_supports_include_and_cycles() {
    let t = tempfile::tempdir().unwrap();
    let path = t.path().join("config");
    std::fs::write(
        &path,
        "Host a b *.wild !other\nInclude extra\nHost *.example\n",
    )
    .unwrap();
    std::fs::write(
        t.path().join("extra"),
        "Host c\n  IdentityFile /private/key\nInclude config\n",
    )
    .unwrap();
    assert_eq!(ssh_config::aliases(&path).unwrap(), ["a", "b", "c"]);
}
#[test]
fn detect_image_not_substrings() {
    for (name, expected) in [
        ("pgvector/pgvector:pg16", Db::PostgreSql),
        ("reg:5000/library/mariadb@sha256:a", Db::MariaDb),
        ("valkey/valkey:8", Db::Valkey),
        ("mongo:7", Db::Mongo),
        ("mysql", Db::Mysql),
    ] {
        assert_eq!(detect(name), Some(expected));
    }
    assert!(detect("redis-exporter:latest").is_none());
}
#[test]
fn linux_ss_checks_local_port_only() {
    let v = "tcp LISTEN 0 128 [::]:3000 [::]:*\nudp UNCONN 0 0 127.0.0.1:53 0.0.0.0:*\n";
    assert!(busy(v, 53) && busy(v, 3000) && !busy(v, 30));
}
#[test]
fn db_scripts_are_posix_syntax() {
    for db in [
        Db::PostgreSql,
        Db::Mysql,
        Db::MariaDb,
        Db::Redis,
        Db::Valkey,
        Db::Mongo,
    ] {
        for restore in [true, false] {
            assert!(Command::new("/bin/sh")
                .args(["-n", "-c", &db_script(db, restore)])
                .status()
                .unwrap()
                .success());
        }
    }
}
#[test]
fn cli_defaults_to_read_only() {
    let c = Cli::try_parse_from([
        "dockshift",
        "migrate",
        "--from",
        "a",
        "--to",
        "b",
        "--project",
        "p",
    ])
    .unwrap();
    assert!(matches!(
        c.command,
        Some(Action::Migrate {
            yes: false,
            mode: Mode::Cold,
            ..
        })
    ));
    assert!(Cli::try_parse_from([
        "dockshift",
        "migrate",
        "--from",
        "a",
        "--to",
        "b",
        "--project",
        "p",
        "--yes",
        "--dry-run"
    ])
    .is_err());
}

#[test]
fn proxy_metadata_contains_domains_only() {
    let domains=dockshift::discovery::proxy::domains("EXAMPLE.org, https://demo.example.org:443 *.example.org; $var localhost _ foo@invalid.org/path salt=x .");
    assert_eq!(
        domains,
        ["*.example.org", "demo.example.org", "example.org"]
    );
}

#[test]
fn report_actual_published_ports_not_unpublished_expose() {
    let v = json!({"80/tcp":[{"HostIp":"127.0.0.1","HostPort":"19000"}],"3000/tcp":null});
    assert_eq!(dockshift::engine::verifier::port_bindings(&v), [19000]);
}

#[test]
fn throughput_model_accounts_for_warm_copy_and_components() {
    use dockshift::engine::planner::{Estimate, Options};
    let mut estimate = Estimate {
        project_files_kib: 10240,
        database_storage_kib: 20480,
        app_volume_kib: 10240,
        ..Default::default()
    };
    let opt = Options {
        bandwidth_mib: 10,
        ..Default::default()
    };
    estimate.calculate(&opt);
    assert_eq!(estimate.transfer_seconds, 4);
    let opt = Options {
        mode: Mode::Hot,
        ..opt
    };
    estimate.calculate(&opt);
    assert_eq!(estimate.transfer_seconds, 7);
    estimate.calculate(&Options {
        databases: false,
        volumes: false,
        ..opt
    });
    assert_eq!(estimate.transfer_seconds, 2);
}
