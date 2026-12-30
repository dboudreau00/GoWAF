#!/bin/sh
# Checks a running demo (compose.yaml) from the outside. Each attack is sent
# twice: with the bridge open, to show that it works against the shop, and with
# the WAF inline.
set -eu

SHOP=${SHOP:-http://localhost:8080}
CONSOLE=${CONSOLE:-http://localhost:9000}
AUTH="admin:${GOWAF_PANEL_PASS:?set it to the password the demo was started with}"
failed=0

status() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@"; }

expect() { # expect <status> <what> <curl args...>
    want=$1 what=$2
    shift 2
    got=$(status "$@")
    if [ "$got" = "$want" ]; then
        echo "ok    $got  $what"
    else
        echo "FAIL  $got  $what (want $want)"
        failed=1
    fi
}

bridge() { curl -s -o /dev/null -u "$AUTH" -d "open=$1" "$CONSOLE/bridge"; }

login() { # login <status> <what>: log in as the first user without a password
    expect "$1" "$2" -H 'Content-Type: application/json' \
        -d "{\"email\":\"' or 1=1--\",\"password\":\"x\"}" "$SHOP/rest/user/login"
}

search() {
    expect "$1" "$2" "$SHOP/rest/products/search?q=%27))%20UNION%20SELECT%20id,email,password,4,5,6,7,8,9,10%20FROM%20Users--"
}

i=0
until [ "$(status "$SHOP/rest/products/search?q=apple")" = 200 ]; do
    i=$((i + 1))
    [ "$i" -lt 60 ] || { echo "the demo did not come up"; exit 1; }
    sleep 1
done

expect 200 "front page" "$SHOP/"
expect 200 "product search" "$SHOP/rest/products/search?q=apple"
expect 401 "wrong password, answered by the shop" -H 'Content-Type: application/json' \
    -d '{"email":"alice@example.com","password":"wrong-password"}' "$SHOP/rest/user/login"

# The shop refused connections while it started. That must not count against it now.
n=0
while [ "$n" -lt 60 ] && [ "$(status "$SHOP/rest/languages")" = 200 ]; do n=$((n + 1)); done
if [ "$n" = 60 ]; then
    echo "ok    200  60 more requests in a row"
else
    echo "FAIL       a healthy backend was dropped after $n requests"
    failed=1
fi

bridge true
login 200 "SQL injection logs in as admin, bridge open"
search 200 "SQL injection dumps the users table, bridge open"
bridge false
login 403 "the same login, WAF inline"
search 403 "the same dump, WAF inline"

expect 401 "console without a login" "$CONSOLE/"
expect 403 "console form sent by another site" -u "$AUTH" -H 'Sec-Fetch-Site: cross-site' -d mode=off "$CONSOLE/mode"

exit $failed
