#!/bin/sh
# Throwaway PostgreSQL pair with streaming replication for the store's failover test
# (`core-store` test `postgres_failover_when_available`). Usage, as root (docker):
#   tools/pg-ha.sh up DIR     primary cc-pg-a and hot standby cc-pg-b (postgres:17), reachable
#                             only through Unix sockets in DIR/a and DIR/b; prints the
#                             variables for the test
#   tools/pg-ha.sh down DIR   removes both containers with their data, the network and DIR
# Test only: trust authentication inside a private network without published ports.
set -eu
CMD=$1
DIR=$2
NET=cc-pgha
IMAGE=postgres:17
case "$CMD" in
up)
  mkdir -p "$DIR/a" "$DIR/b" "$DIR/init"
  chmod 777 "$DIR/a" "$DIR/b"
  # The standby copies the primary with a replication connection: allow it in the network.
  printf '#!/bin/sh\necho "host replication all samenet trust" >> "$PGDATA/pg_hba.conf"\n' \
    > "$DIR/init/replication.sh"
  chmod 755 "$DIR/init/replication.sh"
  docker network create --internal "$NET" >/dev/null
  docker run -d --name cc-pg-a --network "$NET" -e POSTGRES_HOST_AUTH_METHOD=trust \
    -v "$DIR/a:/var/run/postgresql" -v "$DIR/init:/docker-entrypoint-initdb.d:ro" \
    "$IMAGE" >/dev/null
  # Base backup once the primary is up after its initialisation, then run as hot standby.
  docker run -d --name cc-pg-b --network "$NET" --user postgres \
    -v "$DIR/b:/var/run/postgresql" "$IMAGE" sh -c '
      D=/var/lib/postgresql/data
      until pg_basebackup -h cc-pg-a -U postgres -D "$D" -R -X stream 2>/dev/null; do
        rm -rf "${D:?}"/*; sleep 1
      done
      chmod 700 "$D"
      exec postgres -D "$D"' >/dev/null
  i=0
  until [ -S "$DIR/b/.s.PGSQL.5432" ] && docker exec cc-pg-b pg_isready -q 2>/dev/null; do
    i=$((i + 1)); [ $i -lt 120 ] || { echo "standby did not start" >&2; exit 1; }
    sleep 1
  done
  echo "COMMSCRAFT_TEST_POSTGRES_HA_PRIMARY='host=$DIR/a user=postgres dbname=postgres'"
  echo "COMMSCRAFT_TEST_POSTGRES_HA_STANDBY='host=$DIR/b user=postgres dbname=postgres'"
  ;;
down)
  docker rm -f -v cc-pg-a cc-pg-b >/dev/null 2>&1 || true
  docker network rm "$NET" >/dev/null 2>&1 || true
  rm -rf "${DIR:?}"
  ;;
*)
  echo "usage: $0 up|down DIR" >&2
  exit 2
  ;;
esac
