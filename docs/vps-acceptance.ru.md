# Приёмочный тест на двух отдельных VPS

**Не выполнен внешне на момент подготовки кандидата**: автоматические тесты гоняют два одноразовых Linux Docker Engine по настоящему SSH внутри GitHub Actions. Это отличная проверка протокола и данных, но не полноценная проверка двух независимых VPS через интернет. Для стабильного 1.0.0 необходим этот отдельный прогон.

Используйте только тестовые VPS и учётную запись с явно разрешённым Docker-доступом. Не применяйте эти команды к существующей рабочей системе. Специально созданный проект должен отсутствовать на обоих хостах. Настройте известные SSH fingerprints и алиасы `dockshift-test-source`, `dockshift-test-target`. Не открывайте порт Docker Engine. Не используйте промышленную БД.

## Подготовка одноразового Compose-проекта на источнике

```sh
umask 077
mkdir /srv/dockshift-vps-fixture
cd /srv/dockshift-vps-fixture
printf 'TEST_DB_PASSWORD=%s\n' "$(openssl rand -hex 24)" > .env
mkdir code
printf 'dockshift fixture\n' > code/hello.txt
cat > compose.yaml <<'YAML'
services:
  app:
    image: alpine:3.21
    command: ["sh", "-c", "sleep infinity"]
    volumes: [assets:/assets, ./code:/code]
  db:
    image: postgres:16-alpine
    environment:
      POSTGRES_PASSWORD: ${TEST_DB_PASSWORD}
    volumes: [pg:/var/lib/postgresql/data]
  cache:
    image: redis:7-alpine
    volumes: [rdb:/data]
volumes:
  assets: {}
  pg: {}
  rdb: {}
YAML
docker compose up -d
docker compose exec -T app sh -c 'printf "asset 42\n" > /assets/example.txt'
# дождаться готовности Postgres
docker compose exec -T db pg_isready -h 127.0.0.1
docker compose exec -T db psql -U postgres -c 'CREATE TABLE check_items AS SELECT 42 AS value'
docker compose exec -T cache redis-cli SET check_item forty-two
```

На обеих VPS необходим GNU tar/coreutils, Bash, util-linux flock, Docker Compose v2, ss. На целевой должен существовать родительский каталог /srv, но не /srv/dockshift-vps-fixture-target. Не публикуются веб-порты или пароли БД.

## С машины оператора

```sh
dockshift inspect --host dockshift-test-source
dockshift migrate --from dockshift-test-source --to dockshift-test-target \
  --project dockshift-vps-fixture --destination /srv/dockshift-vps-fixture-target --dry-run
```

Проверьте размер, списки контейнеров и томов, отсутствие blocker, разные Docker engine IDs. Если всё верно и тестовые данные имеют резервную копию, повторите команду с `--yes` вместо `--dry-run`. Для этого первого внешнего прогона рекомендован cold + relay.

## Проверка на цели

```sh
cd /srv/dockshift-vps-fixture-target
docker compose -p dockshift-vps-fixture ps
docker compose -p dockshift-vps-fixture exec -T db psql -U postgres -Atc 'SELECT value FROM check_items'
docker compose -p dockshift-vps-fixture exec -T cache redis-cli GET check_item
docker compose -p dockshift-vps-fixture exec -T app cat /assets/example.txt
cat code/hello.txt
```

Ожидаются 42, forty-two, asset 42, dockshift fixture. Убедитесь, что исходные контейнеры остановлены и исходные тома сохранены. Сверьте экспортированный отчёт и SHA-256, проверьте свободное место и отсутствие staging-локов после успеха. Не запускайте одновременно исходное и целевое приложение с общими внешними писателями.

На втором отдельном тестовом проекте повторите hot/direct, если между VPS заранее настроен собственный проверенный SSH-маршрут, затем прервите передачу в состоянии frozen (только тестовый проект), проверьте `dockshift jobs` и продолжите `recover ID --yes`. Если остановка произошла на стадии применения, продолжение должно быть запрещено: изучите журнал, исключите новых писателей на цели и отдельно решите вопрос отката. На третьем тестовом проекте намеренно вызовите сбой healthcheck цели, убедитесь в сообщении rollback completed и восстановлении источника.

Зафиксируйте Linux и Docker Compose версии обеих VPS, архитектуру, размер данных, время, режим, достигнутые этапы и фактические ответы БД. Не публикуйте приватные хосты, реальные секреты, журналы целиком или данные клиента. После проверки удаляйте только созданные вами одноразовые проекты, удостоверившись в точных именах; не запускайте глобальную очистку Docker.

Для rc.3 дополнительно пройдите [визард переноса](cutover.ru.md). Не подтверждайте шаги по предположению.
