#!/usr/bin/env bash
# =====================================================================
#  webwas-precheck-agent.sh - Web/WAS(Apache·WildFly·Tomcat·Nginx) 사전점검 대시보드 에이전트
#
#  서버에 설치되어 1분마다(systemd 타이머 또는 cron) 대시보드에 "점검할 차례인지" 묻고,
#  차례이면 이 서버에서 실행 중인 제품을 찾아 같은 폴더의 점검 스크립트를 실행하고 결과 리포트를 대시보드로 보냅니다.
#    Apache(httpd)  → apache_precheck.sh
#    WildFly        → wildfly_precheck.sh
#    Tomcat         → tomcat_precheck.sh
#    Nginx          → nginx_precheck.sh
#    JBoss AS 6(구형) → jboss6_precheck.sh   (WildFly/AS7+ 와 구조가 다른 EOL 제품. run.jar/org.jboss.Main 로 기동)
#  점검 직전에 대시보드에서 제품별 최신 CVE 목록(/agent-api/cve/제품)을 받아 스크립트에 넘깁니다(PRECHECK_CVE_DB).
#  받지 못하면(대시보드 장애 등) 지난번에 받은 목록 → 스크립트 내장 목록 순서로 씁니다.
#
#  - 대시보드 쪽으로 나가는 연결(HTTP/HTTPS)만 사용합니다. 서버에 포트를 열지 않습니다.
#  - 대시보드는 "실행해라/말아라"만 알려 줍니다. 명령어·인자를 받아 실행하지 않습니다.
#    실행되는 것은 이 서버에 설치된 점검 스크립트뿐이며, CVE 목록은 스크립트가 "데이터"로만 읽습니다.
#  - 대시보드가 꺼져 있으면 리포트를 outbox 에 보관했다가 다음에 다시 보냅니다.
#
#  사용법 (root):
#    webwas-precheck-agent.sh poll   ← 타이머/cron 이 1분마다 실행 (차례일 때만 점검)
#    webwas-precheck-agent.sh detect ← 이 서버에서 점검할 제품만 확인 (점검·전송 안 함)
#    webwas-precheck-agent.sh run    ← 지금 바로 점검하고 결과 전송
#    webwas-precheck-agent.sh test   ← 대시보드 연결·인증만 확인
#
#  설정 파일: /etc/webwas-precheck-agent.conf (install.sh 가 만듦)
#    DASHBOARD_URL=https://대시보드주소/webwas-precheck
#    AGENT_NAME=web01
#    AGENT_TOKEN=...
#    CA_CERT=            (사설 인증서면 CA 파일 경로)
#    RUN_TIMEOUT=3600    (제품 하나 점검 최대 실행 시간, 초)
#    PRODUCTS=auto       (auto = 실행 중인 제품 자동 탐지 / 직접 지정: "apache tomcat" 처럼 공백으로)
#    RECENT_DAYS=30      (점검 스크립트 -d 값)
#    APACHE_LOG_PATHS=   (apache_precheck.sh  -l 값, 접근 로그 경로를 직접 지정할 때)
#    WILDFLY_LOG_PATHS=  (wildfly_precheck.sh -l 값. 예: 앞단 Apache 로그)
#    TOMCAT_LOG_PATHS=   (tomcat_precheck.sh  -l 값)
#    NGINX_LOG_PATHS=    (nginx_precheck.sh   -l 값)
#    WILDFLY_SERVER_LOG_PATHS= (wildfly_precheck.sh -s 값, server.log 가 표준 위치가 아닐 때)
#    TOMCAT_SERVER_LOG_PATHS=  (tomcat_precheck.sh  -s 값, catalina.out 등이 logs 폴더 밖에 있을 때)
#    WILDFLY_EXTRA_HOMES=      (꺼져 있는/대기 WildFly 인스턴스도 추가 점검. 공백으로 여러 개.
#                               지정하면 실행 중 WildFly 가 없어도 wildfly 점검이 자동 포함됨.
#                               각 항목: '설치폴더' | '설치폴더|작업폴더' | '설치폴더|작업폴더|설정파일명'
#                                 설치폴더=JBOSS_HOME(jboss-modules.jar 있는 곳),
#                                 작업폴더=jboss.server.base.dir(설치폴더와 다를 때),
#                                 설정파일명=-c 값(예: standalone-SERP.xml)
#                               예1: WILDFLY_EXTRA_HOMES="/opt/wildfly-standby1 /opt/wildfly-standby2"
#                               예2: WILDFLY_EXTRA_HOMES="/opt/wildfly-26|/opt/wildfly-26/domains/SERP|standalone-SERP.xml")
#    WILDFLY_WEBROOTS=         (실제 서비스되는 웹 폴더를 웹쉘 추가 점검. 공백으로 여러 개.
#                               배포 폴더가 비표준 위치라 자동 탐지가 안 될 때. 파일 기반이라 인스턴스 꺼져 있어도 동작.
#                               예: WILDFLY_WEBROOTS="/WAS_DATA/webRoot/serpcshome /PRJ/PORTAL/serphome/src/scms")
#    JBOSS6_HOME=              (구형 JBoss AS 6 설치 폴더(JBOSS_HOME, run.jar 가 있는 곳). jboss6_precheck.sh -H 값.
#                               지정하면 실행 중 JBoss 6 이 없어도(꺼져 있어도) jboss6 점검이 자동 포함됨.
#                               예: JBOSS6_HOME="/opt/jboss-6.0.0.M1")
#    JBOSS6_PROFILE=           (점검할 서버 구성(인스턴스). jboss6_precheck.sh -P 값.
#                               - 비워 두면: server/ 와 domains/ 아래 인스턴스를 자동 발견해 모두 점검(권장).
#                               - 이름: 표준 server/<이름>, 없으면 커스텀 domains/<이름> 에서 찾음.
#                               - 전체 경로: 비표준 위치의 인스턴스 폴더를 직접 지정.
#                               - 공백으로 여러 개 지정 가능.
#                               예: JBOSS6_PROFILE="srnd_proj10 srnd_proj11"
#                               예: JBOSS6_PROFILE="/opt/jboss-6.0.0.M1/domains/srnd_proj10")
#    JBOSS6_LOG_PATHS=         (jboss6_precheck.sh -l 값, 접근 로그 경로를 직접 지정할 때(예: 앞단 Apache 로그))
#    JBOSS6_SERVER_LOG_PATHS=  (jboss6_precheck.sh -s 값, server.log 가 표준 위치가 아닐 때)
#                               ※ 경로 안 %P 는 인스턴스 이름으로 치환됨(인스턴스마다 자기 로그만 스캔).
#                               예: JBOSS6_SERVER_LOG_PATHS="/opt/jboss-6.0.0.M1/domains/%P/logs/waslog/*.log"
#    JBOSS6_WEBROOTS=          (실제 서비스되는 웹 폴더를 웹쉘 추가 점검. 공백으로 여러 개.)
# =====================================================================

AGENT_VERSION="2.10.7"   # 2.4.0: 원격 스크립트 업데이트 / 2.5.0: RECENT_DAYS·RUN_TIMEOUT 원격 지정 / 2.6.0: keepalive 고아 방지 / 2.6.1: 리포트 보냈으면 '성공' 표시 / 2.7.0: [점검 중단] 버튼(abort) / 2.8.0: 로그 최대 스캔 크기(-m, MAX_LOG_SCAN_MB) — 거대 로그는 끝부분만 점검(경고) / 2.9.0: 꺼져 있는/대기 WildFly 인스턴스 추가 점검(WILDFLY_EXTRA_HOMES, -E) / 2.9.1: EXTRA_HOMES 지정 시 wildfly 자동 포함 + 작업폴더·설정파일명 지정(설치폴더|작업폴더|설정파일명) / 2.9.2: 설정파일명을 전체경로로 주면 그 폴더를 설정 폴더로 사용(표준 configuration 이 아니라 conf 등일 때) / 2.9.3: 실제 서비스되는 웹 폴더 웹쉘 추가 점검(WILDFLY_WEBROOTS, -W) / 2.10.0: 구형 JBoss AS 6(jboss6) 점검 추가 — 자동 탐지(org.jboss.Main/run.jar) + 꺼진 인스턴스 JBOSS6_HOME 지정 / 2.10.1: 점검 스크립트 일부가 없어도 die 하지 않고 건너뜀(부분 업데이트 시 오프라인 방지) + 업데이트 받을 목록을 ALL_PRODUCTS 에서 자동 생성 / 2.10.2: jboss6 비표준 레이아웃(domains/&lt;프로젝트>) + 다중 인스턴스 자동 탐지·인스턴스별 리포트 / 2.10.3: jboss6 로그 경로에 %P(인스턴스 이름) 치환 지원 — 인스턴스마다 자기 로그만 스캔(비표준 로그 레이아웃) / 2.10.4: 아파치 [4] 침해흔적(경로탐색·명령실행/웹쉘) 상세 출력 — 집계(200/4xx/출발IP)·탐지 키워드·요청 샘플을 리포트에 표시 / 2.10.5: WildFly [4] server.log 침해흔적(역직렬화·SQL인젝션·ICE) 상세화 — 건수·에러유형 분포·스택트레이스 전체(연관 쿼리/호출경로)·기타 ERROR 예외 요약 / 2.10.6: Tomcat [4] catalina 로그도 동일 상세화(트레이스·연관·기타 오류, juli DD-Mon-YYYY 포맷 인식) / 2.10.7: jboss6 [4] server.log 역직렬화·JNDI 흔적 상세화(트레이스·유형분포·기타오류) + 대시보드 요약/탭에 JBoss AS 6 추가
CONF="${WEBWAS_PRECHECK_AGENT_CONF:-/etc/webwas-precheck-agent.conf}"
BASE_DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
ALL_PRODUCTS="apache wildfly tomcat nginx jboss6"   # 순서 고정 (스크립트 SHA-256 계산 순서 = 대시보드 Product 순서와 같음). jboss6 은 반드시 맨 끝.
OUTBOX="$BASE_DIR/outbox"
CVE_DIR="$BASE_DIR/cve"
SENT="$BASE_DIR/sent"
LOCK="$BASE_DIR/.lock"
KEEP_SENT=20

log() { printf '%s [webwas-precheck-agent] %s\n' "$(date '+%F %T')" "$*" >&2; }
die() { log "오류: $*"; exit 1; }

[ "$(id -u)" -eq 0 ] || die "root 로 실행해야 합니다. (sudo $0 ${1:-poll})"
[ -r "$CONF" ] || die "설정 파일이 없습니다: $CONF  (install.sh 로 설치하세요)"
# shellcheck disable=SC1090
. "$CONF"
[ -n "${DASHBOARD_URL:-}" ] && [ -n "${AGENT_NAME:-}" ] && [ -n "${AGENT_TOKEN:-}" ] || die "설정 파일에 DASHBOARD_URL / AGENT_NAME / AGENT_TOKEN 이 필요합니다."
# 점검 스크립트가 일부 없더라도 '죽지 않는다'(die 금지). 없는 제품은 건너뛰고 경고만 남긴다.
#   이유: 스크립트 자가 업데이트는 '이전 버전' 에이전트가 수행하므로, 새로 추가된 제품 스크립트는
#   업데이트 직후 한 박자 늦게 도착할 수 있다. 여기서 die 하면 하트비트조차 못 보내 대시보드에 '오프라인'으로
#   표기되고, 스스로 복구(다음 업데이트 수신)도 불가능해진다. 없으면 SHA 가 대시보드와 달라져
#   [스크립트 업데이트] 버튼이 계속 떠서, 다음 업데이트에서 자동으로 채워진다.
_missing=""
for p in $ALL_PRODUCTS; do [ -r "$BASE_DIR/${p}_precheck.sh" ] || _missing="$_missing ${p}_precheck.sh"; done
[ -n "$_missing" ] && log "경고: 점검 스크립트 없음(해당 제품 건너뜀, 온라인 유지):$_missing → 대시보드 [스크립트 업데이트]로 받으세요."
DASHBOARD_URL="${DASHBOARD_URL%/}"
RUN_TIMEOUT="${RUN_TIMEOUT:-3600}"
command -v curl >/dev/null 2>&1 || die "curl 이 필요합니다."

umask 077
mkdir -p "$OUTBOX" "$SENT" "$CVE_DIR"
WORK="$(mktemp -d /tmp/webwas-precheck-agent.XXXXXX)" || die "임시 폴더를 만들 수 없습니다."
trap 'keepalive_stop; rm -rf "$WORK"' EXIT

# 토큰이 ps 명령에 보이지 않도록 curl 설정 파일(권한 600)로 헤더를 넘김
CURLCFG="$WORK/curl.cfg"
{
  printf 'header = "X-Precheck-Agent: %s"\n' "$AGENT_NAME"
  printf 'header = "Authorization: Bearer %s"\n' "$AGENT_TOKEN"
  printf 'connect-timeout = 10\nmax-time = 120\nsilent\nshow-error\n'
  [ -n "${CA_CERT:-}" ] && printf 'cacert = "%s"\n' "$CA_CERT"
} > "$CURLCFG"

# api <경로> [curl 인자...]  → 응답 본문은 $WORK/resp, HTTP 코드는 표준출력
api() {
  local path="$1"; shift
  curl -K "$CURLCFG" -o "$WORK/resp" -w '%{http_code}' "$@" "$DASHBOARD_URL/agent-api/$path" 2>"$WORK/curl.err"
}

# 점검 스크립트 3개를 정해진 순서로 이어 붙인 SHA-256 (대시보드의 것과 같으면 "스크립트 최신")
script_sha() {
  command -v sha256sum >/dev/null 2>&1 || { echo ""; return; }
  # 없는 스크립트는 빈 내용으로 처리(2>/dev/null) → 대시보드(전체 보유)와 SHA 가 달라져 업데이트 버튼이 유지됨.
  local p; for p in $ALL_PRODUCTS; do cat "$BASE_DIR/${p}_precheck.sh" 2>/dev/null; done | sha256sum | awk '{print $1}'
}

# 이 서버에서 점검할 제품 (PRODUCTS=auto 면 실행 중인 프로세스로 판단)
detect_products() {
  local want="${PRODUCTS:-auto}" out="" p
  if [ "$want" != "auto" ]; then
    for p in $want; do case " $ALL_PRODUCTS " in *" $p "*) out="$out $p" ;; esac; done
    echo "${out# }"; return
  fi
  local ps_out; ps_out="$(ps -e -o comm= -o args= 2>/dev/null)"
  printf '%s\n' "$ps_out" | grep -qE '^(httpd|apache2|httpd\.worker|httpd\.event)[[:space:]]' && out="$out apache"
  printf '%s\n' "$ps_out" | grep -q 'jboss-modules\.jar' && out="$out wildfly"
  printf '%s\n' "$ps_out" | grep -q 'org\.apache\.catalina\.startup\.Bootstrap' && out="$out tomcat"
  printf '%s\n' "$ps_out" | grep -qE '^nginx[[:space:]]+nginx: master process' && out="$out nginx"
  # JBoss AS 6(구형) = run.jar + org.jboss.Main 으로 기동. WildFly/AS7+(jboss-modules.jar)와 겹치지 않도록
  # jboss-modules.jar 가 없는 경우에만 jboss6 로 본다.
  if ! printf '%s\n' "$ps_out" | grep -q 'jboss-modules\.jar' \
     && printf '%s\n' "$ps_out" | grep -qE 'org\.jboss\.Main|/run\.jar'; then out="$out jboss6"; fi
  echo "${out# }"
}

# 제품별 최신 CVE 목록 받기 (실패하면 지난번 목록 유지). 사용할 파일 경로 출력 (없으면 빈 값)
fetch_cve() {
  local p="$1" f="$CVE_DIR/${1}_cve.txt" code
  code="$(api "cve/$p" -X GET)"
  if [ "$code" = "200" ] && grep -q '^# --- CVE_DB 시작' "$WORK/resp" && grep -q '^CVE-' "$WORK/resp"; then
    mv -f "$WORK/resp" "$f"
  else
    log "CVE 목록 받기 실패($p, HTTP ${code:-없음}) → $( [ -s "$f" ] && echo '지난번 목록' || echo '스크립트 내장 목록') 사용"
  fi
  [ -s "$f" ] && echo "$f"
}

heartbeat() { # $1 = busy(0/1), $2 = probe(0/1, 연결 확인만)
  api heartbeat -X POST \
    --data-urlencode "probe=${2:-0}" \
    --data-urlencode "hostname=$(hostname -f 2>/dev/null || hostname)" \
    --data-urlencode "version=$AGENT_VERSION" \
    --data-urlencode "scriptSha256=$(script_sha)" \
    --data-urlencode "busy=$1"
}

# 점검이 오래 걸려도(수 분) 대시보드에 "오프라인"으로 보이지 않도록, 점검하는 동안 1분마다 "점검 중" 신호를 보냄.
# (systemd 타이머는 점검이 끝날 때까지 다음 poll 을 시작하지 않으므로 이 신호가 없으면 3분 뒤 오프라인으로 보임)
# 프로세스와 그 자식(손자 포함) 전체를 신호로 종료. (점검 중단 시 timeout→bash→grep 트리까지 정리)
kill_tree() {
  local pid="$1" sig="${2:-TERM}" ch
  for ch in $(pgrep -P "$pid" 2>/dev/null); do kill_tree "$ch" "$sig"; done
  kill -"$sig" "$pid" 2>/dev/null
}

KEEPALIVE_PID=""
keepalive_start() {
  local sha host mainpid=$$
  sha="$(script_sha)"; host="$(hostname -f 2>/dev/null || hostname)"
  (
    while sleep 60; do
      # 에이전트 본체(부모)가 비정상 종료(kill -9·OOM 등으로 trap 이 못 돈 경우)됐으면 스스로 종료.
      # 이 신호가 계속 나가면 대시보드가 "점검중"으로 고착되므로, 고아 프로세스가 되면 1분 안에 멈춘다.
      kill -0 "$mainpid" 2>/dev/null || exit 0
      curl -K "$CURLCFG" -o "$WORK/ka_resp" -X POST --data-urlencode "probe=0" --data-urlencode "hostname=$host" \
        --data-urlencode "version=$AGENT_VERSION" --data-urlencode "scriptSha256=$sha" --data-urlencode "busy=1" \
        "$DASHBOARD_URL/agent-api/heartbeat" 2>/dev/null
      # 대시보드가 '점검 중단'을 지시하면(abort:true) 지금 돌고 있는 점검을 강제 종료한다.
      if grep -q '"abort":true' "$WORK/ka_resp" 2>/dev/null; then
        : > "$WORK/abort"
        c="$(cat "$WORK/child" 2>/dev/null)"
        if [ -n "$c" ]; then kill_tree "$c" TERM; sleep 2; kill_tree "$c" KILL; fi
      fi
    done
  ) </dev/null >/dev/null 2>&1 &
  KEEPALIVE_PID=$!
}
keepalive_stop() {
  [ -n "$KEEPALIVE_PID" ] || return 0
  pkill -P "$KEEPALIVE_PID" 2>/dev/null   # 대기 중인 sleep 도 함께 정리
  kill "$KEEPALIVE_PID" 2>/dev/null
  wait "$KEEPALIVE_PID" 2>/dev/null
  KEEPALIVE_PID=""
}

# outbox 의 리포트를 모두 전송. 전송 성공 수를 출력
flush_outbox() {
  local f code n=0
  for f in "$OUTBOX"/*_precheck_*.txt; do
    [ -f "$f" ] || continue
    code="$(api "report?name=$(basename "$f")" -X POST -H 'Content-Type: text/plain; charset=UTF-8' --data-binary @"$f")"
    if [ "$code" = "200" ]; then
      mv -f "$f" "$SENT/" && n=$((n+1))
    else
      log "리포트 전송 실패($code): $(basename "$f") $(head -c 300 "$WORK/resp" 2>/dev/null) $(cat "$WORK/curl.err" 2>/dev/null)"
    fi
  done
  # 보낸 리포트는 최근 KEEP_SENT 개만 보관
  ls -1t "$SENT"/*_precheck_*.txt 2>/dev/null | tail -n +$((KEEP_SENT+1)) | while read -r old; do rm -f "$old"; done
  echo "$n"
}

# 대시보드가 "스크립트 업데이트"를 지시하면(heartbeat 응답 update:true) 호출.
# 에이전트가 자기 대시보드(DASHBOARD_URL)에서 점검 스크립트 4개 + 에이전트 본체를 다시 받아 교체.
#   - 받은 파일이 비어있지 않고 '#!' 로 시작하고 bash 문법검사를 통과할 때만 교체(원자적 mv). 아니면 기존 유지.
#   - 에이전트 본체는 맨 마지막에 교체 → 다음 타이머 실행부터 새 버전 적용.
update_scripts() {
  log "스크립트 업데이트 시작 (대시보드에서 다시 받기)"
  local name code tmp fail=0 p _names
  # 받을 파일 목록은 ALL_PRODUCTS 에서 만든다(제품을 추가해도 여기서 빠뜨리지 않도록). 에이전트 본체는 맨 마지막.
  local _names=""; for p in $ALL_PRODUCTS; do _names="$_names ${p}_precheck.sh"; done; _names="$_names webwas-precheck-agent.sh"
  for name in $_names; do
    code="$(api "files/$name" -X GET)"
    if [ "$code" = "200" ] && [ -s "$WORK/resp" ] && head -n1 "$WORK/resp" | grep -q '^#!' && bash -n "$WORK/resp" 2>/dev/null; then
      tmp="$BASE_DIR/.upd.$$.$name"
      if cp -f "$WORK/resp" "$tmp" 2>/dev/null && chmod +x "$tmp" && mv -f "$tmp" "$BASE_DIR/$name"; then
        log "  갱신: $name"
      else rm -f "$tmp" 2>/dev/null; log "  실패(쓰기 권한 확인): $name"; fail=1; fi
    else
      log "  실패: $name (HTTP ${code:-없음} 또는 내용 이상 → 건너뜀, 기존 유지)"; fail=1
    fi
  done
  [ "$fail" = 0 ] && log "스크립트 업데이트 완료" || log "스크립트 업데이트 일부 실패 — 대시보드에서 다시 요청하세요"
  heartbeat 0 >/dev/null 2>&1 || true   # 새 스크립트 해시를 바로 보고(화면이 '같음'으로 갱신되도록)
}

# heartbeat 응답($WORK/resp)에 대시보드가 지정한 값이 있으면 설정파일 값보다 우선 적용.
# 대시보드에서 비워 두면(값 없음) 설정파일/기본값을 그대로 씀.
apply_scan_settings() {
  local v
  v="$(grep -oE '"recentDays":[0-9]+' "$WORK/resp" 2>/dev/null | head -n1 | grep -oE '[0-9]+')"
  [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null && RECENT_DAYS="$v"
  v="$(grep -oE '"runTimeout":[0-9]+' "$WORK/resp" 2>/dev/null | head -n1 | grep -oE '[0-9]+')"
  [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null && RUN_TIMEOUT="$v"
  v="$(grep -oE '"maxLogScanMb":[0-9]+' "$WORK/resp" 2>/dev/null | head -n1 | grep -oE '[0-9]+')"
  [ -n "$v" ] && [ "$v" -gt 0 ] 2>/dev/null && MAX_LOG_SCAN_MB="$v"
}

do_run() {
  local marker="$WORK/marker" rc=0 one n_made n_sent msg products p args cve lp slp script done_list="" fail_list=""
  : > "$marker"; sleep 1
  rm -f "$WORK/abort" "$WORK/child"   # 이전 흔적 제거 (중단 표시)
  keepalive_start
  products="$(detect_products)"
  # WILDFLY_EXTRA_HOMES 가 지정돼 있으면, 실행 중인 WildFly 가 없어도 wildfly 점검을 반드시 포함
  # (꺼져 있는/대기 인스턴스만 있는 서버에서도 그 인스턴스를 디스크 기준으로 점검하기 위함)
  if [ -n "${WILDFLY_EXTRA_HOMES:-}" ] && ! printf ' %s ' "$products" | grep -q ' wildfly '; then
    products="${products:+$products }wildfly"
    log "WILDFLY_EXTRA_HOMES 지정됨 → 실행 중 WildFly 가 없어도 wildfly 점검을 포함합니다."
  fi
  # JBOSS6_HOME 가 지정돼 있으면, 실행 중인 JBoss AS 6 이 없어도(꺼져 있어도) jboss6 점검을 반드시 포함
  if [ -n "${JBOSS6_HOME:-}" ] && ! printf ' %s ' "$products" | grep -q ' jboss6 '; then
    products="${products:+$products }jboss6"
    log "JBOSS6_HOME 지정됨 → 실행 중 JBoss AS 6 이 없어도 jboss6 점검을 포함합니다."
  fi
  if [ -z "$products" ]; then
    msg="점검할 제품을 찾지 못함 (실행 중인 Apache/WildFly/Tomcat/Nginx 없음. 꺼져 있으면 설정 파일에 PRODUCTS=\"apache\" 처럼 지정)"
    log "점검 종료: $msg"
    keepalive_stop
    api result -X POST --data-urlencode "exit=3" --data-urlencode "reports=0" --data-urlencode "message=$msg" >/dev/null
    return
  fi
  for p in $products; do
    script="$BASE_DIR/${p}_precheck.sh"
    # 스크립트가 아직 없으면(업데이트 지연 등) 그 제품만 건너뛴다. 죽지 않음 → 나머지 제품은 정상 점검.
    if [ ! -r "$script" ]; then
      log "점검 스크립트 없음, 건너뜀: $script ([스크립트 업데이트] 필요)"
      fail_list="$fail_list $p(스크립트없음)"
      continue
    fi
    args=()
    [ -n "${RECENT_DAYS:-}" ] && args+=(-d "$RECENT_DAYS")
    [ -n "${MAX_LOG_SCAN_MB:-}" ] && [ "$MAX_LOG_SCAN_MB" -gt 0 ] 2>/dev/null && args+=(-m "$MAX_LOG_SCAN_MB")
    case "$p" in
      apache) lp="${APACHE_LOG_PATHS:-${LOG_PATHS:-}}" ;;
      wildfly) lp="${WILDFLY_LOG_PATHS:-}" ;;
      tomcat) lp="${TOMCAT_LOG_PATHS:-}" ;;
      nginx) lp="${NGINX_LOG_PATHS:-}" ;;
      jboss6) lp="${JBOSS6_LOG_PATHS:-}" ;;
    esac
    [ -n "$lp" ] && args+=(-l "$lp")
    case "$p" in
      wildfly) slp="${WILDFLY_SERVER_LOG_PATHS:-}" ;;
      tomcat) slp="${TOMCAT_SERVER_LOG_PATHS:-}" ;;
      jboss6) slp="${JBOSS6_SERVER_LOG_PATHS:-}" ;;
      *) slp="" ;;
    esac
    [ -n "$slp" ] && args+=(-s "$slp")
    # 꺼져 있는/대기(standby) WildFly 인스턴스도 추가로 점검 (설치 폴더 목록을 설정 파일에서 지정)
    [ "$p" = wildfly ] && [ -n "${WILDFLY_EXTRA_HOMES:-}" ] && args+=(-E "$WILDFLY_EXTRA_HOMES")
    # 실제 서비스되는 웹 폴더(비표준 배포 위치)를 웹쉘 추가 점검 (파일 기반, 인스턴스 꺼져 있어도 동작)
    [ "$p" = wildfly ] && [ -n "${WILDFLY_WEBROOTS:-}" ] && args+=(-W "$WILDFLY_WEBROOTS")
    # JBoss AS 6: 설치 폴더(-H)·프로파일(-P)·추가 웹 폴더(-W). 꺼져 있는 인스턴스는 -H 로 디스크 기준 점검.
    if [ "$p" = jboss6 ]; then
      [ -n "${JBOSS6_HOME:-}" ]    && args+=(-H "$JBOSS6_HOME")
      [ -n "${JBOSS6_PROFILE:-}" ] && args+=(-P "$JBOSS6_PROFILE")
      [ -n "${JBOSS6_WEBROOTS:-}" ] && args+=(-W "$JBOSS6_WEBROOTS")
    fi
    cve="$(fetch_cve "$p")"
    log "점검 시작: $script ${args[*]}${cve:+ (CVE 목록: $cve)}"
    # 점검을 백그라운드 자식으로 돌리고 그 PID 를 기록 → keepalive 가 '점검 중단' 지시를 받으면 이 PID 트리를 죽일 수 있음.
    if command -v timeout >/dev/null 2>&1; then
      PRECHECK_NO_SUDO=1 PRECHECK_CVE_DB="$cve" timeout "$RUN_TIMEOUT" bash "$script" "${args[@]}" </dev/null >"$WORK/run_$p.log" 2>&1 &
    else
      PRECHECK_NO_SUDO=1 PRECHECK_CVE_DB="$cve" bash "$script" "${args[@]}" </dev/null >"$WORK/run_$p.log" 2>&1 &
    fi
    echo $! > "$WORK/child"
    wait "$(cat "$WORK/child")"; one=$?
    rm -f "$WORK/child"
    if [ -f "$WORK/abort" ]; then fail_list="$fail_list $p(중단됨)"; rc=130; break; fi
    if [ "$one" -eq 0 ]; then done_list="$done_list $p"; else fail_list="$fail_list $p(exit=$one)"; rc=$one; fi
  done
  # 이번 실행에서 만들어진 리포트(제품·인스턴스가 여러 개면 여러 개)를 outbox 로 옮김
  n_made=0
  while IFS= read -r f; do
    mv -f "$f" "$OUTBOX/" && n_made=$((n_made+1))
  done < <(find /tmp -maxdepth 1 -type f \( -name 'apache_precheck_*.txt' -o -name 'wildfly_precheck_*.txt' -o -name 'tomcat_precheck_*.txt' -o -name 'nginx_precheck_*.txt' -o -name 'jboss6_precheck_*.txt' \) -newer "$marker" 2>/dev/null)
  n_sent="$(flush_outbox)"

  # 메시지는 "실제 성공"을 앞세운다. 리포트를 하나라도 만들어 전송했으면(= 정상 점검됨)
  # 일부 제품이 시간 초과/실패했어도 '성공'으로 표시하고 실패는 뒤에 덧붙인다.
  # (예: WildFly 1개만 시간 초과이고 Apache/Tomcat 은 정상이면 '중단됨'이 아니라 '전송 완료 … / 일부 미완료: wildfly')
  # 그래서 다음 점검에서 그 제품까지 정상 완료되면 '중단됨' 문구가 자동으로 사라진다.
  local done_disp
  done_disp="$(echo $done_list | sed 's/^ *//; s/  */, /g')"
  if [ -f "$WORK/abort" ]; then
    if [ "$n_sent" -gt 0 ]; then msg="관리자 요청으로 중단 (리포트 ${n_sent}개는 전송${done_disp:+: ${done_disp}})"
    else msg="관리자 요청으로 점검을 중단했습니다"; fi
  elif [ "$n_made" -eq 0 ]; then
    if [ "$rc" -eq 124 ]; then msg="점검 시간 초과(${RUN_TIMEOUT}초)로 중단됨:${fail_list}"
    else msg="리포트가 만들어지지 않음 (${products}): $(for p in $products; do tail -n 2 "$WORK/run_$p.log"; done | tr '\n' ' ' | cut -c1-300)"
    fi
  elif [ "$n_sent" -lt "$n_made" ]; then
    msg="리포트 ${n_made}개 중 ${n_sent}개만 전송됨 (나머지는 다음에 재전송)${fail_list:+ / 일부 미완료:${fail_list}}"
  else
    msg="리포트 ${n_sent}개 전송 완료${done_disp:+ (${done_disp})}${fail_list:+ / 일부 미완료:${fail_list}}"
  fi
  log "점검 종료(exit=$rc): $msg"
  keepalive_stop
  api result -X POST --data-urlencode "exit=$rc" --data-urlencode "reports=$n_sent" --data-urlencode "message=$msg" >/dev/null
}

case "${1:-poll}" in
  detect)
    p="$(detect_products)"
    echo "점검할 제품: ${p:-(없음)}  (설정 PRODUCTS=${PRODUCTS:-auto})"
    exit 0
    ;;
  test)
    code="$(heartbeat 0 1)"
    if [ "$code" = "200" ]; then log "대시보드 연결 성공: $DASHBOARD_URL (에이전트 $AGENT_NAME)"; cat "$WORK/resp"; echo; exit 0; fi
    die "대시보드 연결 실패(HTTP ${code:-없음}): $(cat "$WORK/resp" "$WORK/curl.err" 2>/dev/null)"
    ;;
  run|poll)
    exec 9>"$LOCK"
    if ! flock -n 9; then
      # 이미 점검이 진행 중 → 상태만 알림
      [ "$1" = "poll" ] && heartbeat 1 >/dev/null
      [ "$1" = "run" ] && log "이미 점검이 진행 중입니다."
      exit 0
    fi
    if [ "${1:-poll}" = "run" ]; then
      heartbeat 1 >/dev/null
      apply_scan_settings
      do_run
      exit 0
    fi
    [ -n "$(ls -A "$OUTBOX" 2>/dev/null)" ] && flush_outbox >/dev/null
    code="$(heartbeat 0)"
    if [ "$code" != "200" ]; then
      log "heartbeat 실패(HTTP ${code:-없음}): $(head -c 300 "$WORK/resp" 2>/dev/null) $(cat "$WORK/curl.err" 2>/dev/null)"
      exit 1
    fi
    # 응답 플래그·설정을 먼저 읽음 (update_scripts 가 $WORK/resp 를 덮어쓰므로)
    do_upd=0; do_chk=0
    grep -q '"update":true' "$WORK/resp" && do_upd=1
    grep -q '"run":true' "$WORK/resp" && do_chk=1
    apply_scan_settings
    [ "$do_upd" = 1 ] && update_scripts
    [ "$do_chk" = 1 ] && do_run
    ;;
  *)
    echo "사용법: $0 {poll|run|test|detect}"; exit 1 ;;
esac
