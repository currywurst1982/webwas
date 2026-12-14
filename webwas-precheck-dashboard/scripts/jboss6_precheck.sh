#!/usr/bin/env bash
# =====================================================================
#  jboss6_precheck.sh
#  구형 JBoss AS 6 서버 - 패치 전 보안 사전 점검 스크립트
#
#  ※ 중요: JBoss AS 6 은 WildFly / JBoss AS 7+ 와 '구조가 완전히 다른' 구형 제품입니다.
#     - 기동: bin/run.sh → run.jar → org.jboss.Main  (WildFly 의 jboss-modules.jar 아님)
#     - 레이아웃: $JBOSS_HOME/server/<프로파일>/{conf,deploy,log,data} (standalone.xml 아님)
#     - 커뮤니티 JBoss AS 6 및 상용 EAP 6 계열은 모두 '지원 종료(EOL)'라 보안 패치가 없습니다.
#       → 이 스크립트의 가장 중요한 결론은 "최신 WildFly/EAP 로의 교체" 입니다(패치로 해결되지 않음).
#
#  - 읽기 전용: 설정 변경/파일 삭제/서비스 재시작을 하지 않습니다.
#  - 점검 항목
#      [1] 버전 / 설치 폴더 / 실행 상태 확인 (+ EOL 경고)
#      [2] 위험 엔드포인트 노출 (jmx-console·web-console·admin-console·HTTP Invoker) + 기본 관리 계정
#      [3] 실행 계정·바인딩 주소·설정 파일 권한·원격 디버그
#      [4] 침해 흔적 (접근 로그, 배포 폴더 웹쉘 JSP, server.log, 추가 웹 폴더)
#  - 결과: 화면 출력 + 리포트 파일(/tmp/jboss6_precheck_<호스트>_<시각>[_pid<PID>].txt)
#
#  ※ 한계: JBoss AS 6 은 커뮤니티 자료가 적고 설치마다 커스터마이즈가 많습니다. 자동 탐지 + 수동 지정을
#          병행하며, 꺼져 있는 인스턴스는 '디스크 기준'으로만 점검됩니다(실행 중이어야 보는 항목은 제외).
#          CVE-버전 자동 매칭은 하지 않습니다(신뢰할 수 있는 EOL CVE 피드가 없어 오탐 위험).
#
#  사용법:  ./jboss6_precheck.sh            ← 옵션 없이 실행 (실행 중인 JBoss 6 자동 탐지)
#  선택 옵션: [-H JBoss설치폴더] [-P 프로파일] [-d 일수] [-l '로그경로'] [-s '서버로그경로'] [-W '웹폴더'] [-m MB]
#    -H : JBoss AS 6 설치 폴더(JBOSS_HOME, bin/run.jar 가 있는 곳) 직접 지정 (꺼져 있어 자동 탐지가 안 될 때)
#    -P : 점검할 서버 구성(인스턴스). 다음을 모두 허용(공백으로 여러 개 지정 가능):
#          · 이름        → 표준 $JBOSS_HOME/server/<이름>, 없으면 커스텀 $JBOSS_HOME/domains/<이름>
#          · 전체 경로   → 그 폴더를 인스턴스로 사용 (비표준 위치. 예: /opt/jboss-6.0.0.M1/domains/srnd_proj10)
#         생략하면 자동 발견: server/ 와 domains/ 아래에서 conf 또는 deploy 를 가진 모든 인스턴스를 각각 점검.
#         예: -P 'srnd_proj10 srnd_proj11'   또는   -P '/opt/jboss-6.0.0.M1/domains/srnd_proj10'
#    -d : "최근 변경 파일" 점검 기간(일). 기본 30
#    -l : 접근 로그 경로 직접 지정 (와일드카드 가능, 작은따옴표로 감쌀 것. 예: 앞단 Apache 로그)
#    -s : 서버 로그(server.log) 경로 추가 지정 (자동 탐색에 더해서 읽음)
#         ※ -l/-s/-W 경로 안의 %P 는 "현재 점검 중인 인스턴스 이름"으로 치환됨.
#            비표준 로그 레이아웃에서 인스턴스마다 자기 로그만 보게 할 때 유용.
#            예: -s '/opt/jboss-6.0.0.M1/domains/%P/logs/waslog/*.log'
#    -W : 추가로 웹쉘 점검할 '실제 서비스되는' 웹 폴더(공백으로 여러 개, 작은따옴표로 감쌀 것)
#    -m : 로그 1개당 최대 스캔 크기(MB). 0 = 무제한(기본)
# =====================================================================

JBOSS_HOME_ARG=""
PROFILE_ARG=""
RECENT_DAYS=30
LOG_PATHS=""
SERVER_LOG_PATHS=""
WEBROOTS_ARG=""
MAX_LOG_SCAN_MB=0
ORIG_ARGS=("$@")
while getopts "H:P:d:l:s:W:m:h" opt; do
  case "$opt" in
    H) JBOSS_HOME_ARG="$OPTARG" ;;
    P) PROFILE_ARG="$OPTARG" ;;
    d) RECENT_DAYS="$OPTARG" ;;
    l) LOG_PATHS="$OPTARG" ;;
    s) SERVER_LOG_PATHS="$OPTARG" ;;
    W) WEBROOTS_ARG="$OPTARG" ;;
    m) MAX_LOG_SCAN_MB="$OPTARG" ;;
    h) sed -n '2,/^# =\{10,\}$/p' "$0"; exit 0 ;;
    *) echo "알 수 없는 옵션입니다. -h 로 사용법을 확인하세요."; exit 1 ;;
  esac
done
[[ "$RECENT_DAYS" =~ ^[0-9]+$ ]] || RECENT_DAYS=30
case "$MAX_LOG_SCAN_MB" in ''|*[!0-9]*) MAX_LOG_SCAN_MB=0 ;; esac
MAX_LOG_SCAN_BYTES=$(( MAX_LOG_SCAN_MB * 1024 * 1024 ))

# 로그 1개를 스캔용으로 출력. 평문이 상한을 넘으면 끝부분만(tail), 압축이 상한을 넘으면 건너뜀. 상한 0 = 무제한.
logcat() {
  local f="$1" sz
  case "$f" in
    *.gz|*.bz2|*.xz|*.zip|*.Z)
      if [ "$MAX_LOG_SCAN_BYTES" -gt 0 ]; then sz=$(stat -c%s "$f" 2>/dev/null || echo 0); [ "$sz" -gt "$MAX_LOG_SCAN_BYTES" ] && return 0; fi
      zcat -f -- "$f" 2>/dev/null ;;
    *)
      if [ "$MAX_LOG_SCAN_BYTES" -gt 0 ]; then
        sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
        [ "$sz" -gt "$MAX_LOG_SCAN_BYTES" ] && { tail -c "$MAX_LOG_SCAN_BYTES" -- "$f" 2>/dev/null; return 0; }
      fi
      cat -- "$f" 2>/dev/null ;;
  esac
}
log_cap_note() {
  [ "$MAX_LOG_SCAN_BYTES" -gt 0 ] || return 0
  local f sz capped=""
  while IFS= read -r f; do
    [ -f "$f" ] || continue
    sz=$(stat -c%s "$f" 2>/dev/null || echo 0)
    [ "$sz" -gt "$MAX_LOG_SCAN_BYTES" ] && capped="$capped $f"
  done
  [ -n "$capped" ] && warn "로그가 최대 스캔 크기(${MAX_LOG_SCAN_MB}MB)를 넘겨 일부만 점검함(평문은 끝부분, 압축은 건너뜀):${capped} → 이 로그에 묻힌 오래된 공격 흔적은 놓칠 수 있음"
}

SELF="$(readlink -f "$0")"

# --- root 가 아니면 sudo 로 자동 재실행 ----------------------------------
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1 && [ -z "${PRECHECK_NO_SUDO:-}" ]; then
  echo "[안내] root 권한이 필요해 sudo 로 다시 실행합니다. (비밀번호를 물으면 입력하세요)"
  if sudo -v 2>/dev/null; then
    exec sudo PRECHECK_NO_SUDO=1 bash "$SELF" "${ORIG_ARGS[@]}"
  fi
  echo "[안내] sudo 권한을 얻지 못해 현재 계정 권한으로 계속합니다. (결과가 불완전할 수 있음)"
fi

# --- 실행 중인 JBoss AS 6 인스턴스 자동 탐지 ------------------------------
# JBoss AS 6 은 run.jar + org.jboss.Main 으로 기동(WildFly 의 jboss-modules.jar 아님).
# 출력: PID (한 줄에 하나)
detect_jboss6() {
  local pid cl
  for pid in $(ps -e -o pid= -o args= 2>/dev/null | awk '/org\.jboss\.Main|\/run\.jar/ && !/jboss-modules\.jar/ && !/awk/ {print $1}'); do
    cl="$(tr '\0' ' ' < /proc/"$pid"/cmdline 2>/dev/null)"
    case "$cl" in
      *org.jboss.Main*|*run.jar*) echo "$pid" ;;
    esac
  done
}

# -P 한 항목을 '서버 구성(인스턴스) 폴더의 절대경로'로 해석.
#   - 절대경로(/...)면 그대로 사용
#   - 이름이면 표준 $JBOSS_HOME/server/<이름> → 커스텀 $JBOSS_HOME/domains/<이름> 순으로 찾음
#   - 둘 다 없으면 표준 경로를 돌려줌(이후 '없음' 경고)
resolve_profile_dir() {
  local e="$1"
  case "$e" in
    /*) printf '%s\n' "${e%/}"; return ;;
  esac
  if [ -d "$JBOSS_HOME/server/$e" ]; then printf '%s\n' "$JBOSS_HOME/server/$e"
  elif [ -d "$JBOSS_HOME/domains/$e" ]; then printf '%s\n' "$JBOSS_HOME/domains/$e"
  else printf '%s\n' "$JBOSS_HOME/server/$e"; fi
}

# 지정이 없을 때 서버 구성(인스턴스) 폴더 자동 발견.
#   conf/ 또는 deploy/ 를 가진 하위 폴더를 인스턴스로 본다. 표준(server/)·커스텀(domains/) 둘 다 훑는다.
discover_profiles() {
  local base d
  for base in "$JBOSS_HOME/server" "$JBOSS_HOME/domains"; do
    [ -d "$base" ] || continue
    for d in "$base"/*/; do
      [ -d "$d" ] || continue
      if [ -d "${d}conf" ] || [ -d "${d}deploy" ]; then printf '%s\n' "${d%/}"; fi
    done
  done
}

PRECHECK_PID=""
RUNNING=0
if [ -z "$JBOSS_HOME_ARG" ]; then
  _pids="$(detect_jboss6)"
  _n=$(printf '%s\n' "$_pids" | grep -c .)
  if [ "$_n" -ge 1 ]; then
    PRECHECK_PID="$(printf '%s\n' "$_pids" | head -n1)"
    RUNNING=1
  fi
fi

# 실행 중 프로세스에서 JBOSS_HOME·프로파일·실행계정·바인딩주소를 읽는다.
CMDLINE=""
RUN_USER=""
BIND_ADDR=""
if [ -n "$PRECHECK_PID" ]; then
  CMDLINE="$(tr '\0' ' ' < /proc/"$PRECHECK_PID"/cmdline 2>/dev/null)"
  RUN_USER="$(ps -o user= -p "$PRECHECK_PID" 2>/dev/null | tr -d ' ')"
  # -Djboss.home.dir=... 우선, 없으면 classpath 의 run.jar 폴더의 부모
  JH="$(printf '%s' "$CMDLINE" | grep -oE -- '-Djboss\.home\.dir=[^ ]+' | head -n1 | cut -d= -f2-)"
  if [ -z "$JH" ]; then
    RJ="$(printf '%s' "$CMDLINE" | grep -oE -- '[^ ]*/run\.jar' | head -n1)"
    [ -n "$RJ" ] && JH="$(dirname "$(dirname "$RJ")")"
  fi
  [ -n "$JH" ] && JBOSS_HOME_ARG="$JH"
  # 프로파일: -c <profile>  (JBoss 6 run.sh 의 -c 옵션)
  PF="$(printf '%s' "$CMDLINE" | grep -oE -- '(^| )-c +[^ ]+' | head -n1 | awk '{print $2}')"
  [ -z "$PF" ] && PF="$(printf '%s' "$CMDLINE" | grep -oE -- '-Djboss\.server\.name=[^ ]+' | head -n1 | cut -d= -f2-)"
  [ -n "$PF" ] && [ -z "$PROFILE_ARG" ] && PROFILE_ARG="$PF"
  # 바인딩 주소: -b <addr>
  BIND_ADDR="$(printf '%s' "$CMDLINE" | grep -oE -- '(^| )-b +[^ ]+' | head -n1 | awk '{print $2}')"
  # 서버 구성 폴더(비표준 base dir 대응): jboss.server.home.dir 가 가장 정확, 없으면 base.dir + 이름
  SHOME="$(printf '%s' "$CMDLINE" | grep -oE -- '-Djboss\.server\.home\.dir=[^ ]+' | head -n1 | cut -d= -f2-)"
  SBASE="$(printf '%s' "$CMDLINE" | grep -oE -- '-Djboss\.server\.base\.dir=[^ ]+' | head -n1 | cut -d= -f2-)"
fi

JBOSS_HOME="${JBOSS_HOME_ARG%/}"

# --- 점검할 서버 구성(인스턴스) 폴더 결정 --------------------------------
# 우선순위: -P 지정 > 실행 중 프로세스에서 읽은 경로 > 자동 발견(server/*, domains/*) > 표준 server/default
TARGETS=()
if [ -n "$PROFILE_ARG" ]; then
  for _e in $PROFILE_ARG; do TARGETS+=("$(resolve_profile_dir "$_e")"); done
elif [ -n "${SHOME:-}" ]; then
  TARGETS+=("${SHOME%/}")
elif [ -n "${SBASE:-}" ] && [ -n "${PF:-}" ]; then
  TARGETS+=("${SBASE%/}/$PF")
elif [ -n "$JBOSS_HOME" ]; then
  while IFS= read -r _d; do TARGETS+=("$_d"); done < <(discover_profiles)
  [ ${#TARGETS[@]} -eq 0 ] && TARGETS+=("$JBOSS_HOME/server/default")
fi

# 인스턴스가 여러 개면 각각 따로 점검(리포트도 각각). 자신을 1개씩 재실행.
if [ "${#TARGETS[@]}" -gt 1 ] && [ -z "${PRECHECK_ONE:-}" ]; then
  echo "[안내] 점검할 JBoss AS 6 인스턴스 ${#TARGETS[@]}개 발견 → 각각 점검합니다:"
  for _t in "${TARGETS[@]}"; do echo "    - $_t"; done
  _rc=0
  for _t in "${TARGETS[@]}"; do
    PASS=(-H "$JBOSS_HOME" -P "$_t" -d "$RECENT_DAYS")
    [ -n "$LOG_PATHS" ]        && PASS+=(-l "$LOG_PATHS")
    [ -n "$SERVER_LOG_PATHS" ] && PASS+=(-s "$SERVER_LOG_PATHS")
    [ -n "$WEBROOTS_ARG" ]     && PASS+=(-W "$WEBROOTS_ARG")
    [ "$MAX_LOG_SCAN_MB" -gt 0 ] 2>/dev/null && PASS+=(-m "$MAX_LOG_SCAN_MB")
    PRECHECK_ONE=1 PRECHECK_NO_SUDO=1 bash "$SELF" "${PASS[@]}" || _rc=$?
  done
  exit "$_rc"
fi

# 단일 인스턴스
CONFIG_DIR="${TARGETS[0]:-$JBOSS_HOME/server/default}"
PROFILE="$(basename "$CONFIG_DIR")"

# 로그 경로의 %P 를 현재 인스턴스 이름으로 치환 (인스턴스별 커스텀 로그 레이아웃 지원).
# 재실행(각 인스턴스)마다 자기 이름으로 바뀌므로, 인스턴스는 자기 로그만 스캔한다.
LOG_PATHS="${LOG_PATHS//%P/$PROFILE}"
SERVER_LOG_PATHS="${SERVER_LOG_PATHS//%P/$PROFILE}"
WEBROOTS_ARG="${WEBROOTS_ARG//%P/$PROFILE}"

# --- 리포트 파일 ----------------------------------------------------------
TS="$(date +%Y%m%d_%H%M%S)"
_HOST="$(hostname -s 2>/dev/null || echo host)"
# 인스턴스(프로파일) 태그 — 같은 서버의 여러 인스턴스 리포트가 서로 덮어쓰지 않도록
_PTAG="$(printf '%s' "$PROFILE" | tr -c 'A-Za-z0-9' '_' | sed 's/^_*//; s/_*$//')"
if [ -n "$PRECHECK_PID" ]; then
  REPORT="/tmp/jboss6_precheck_${_HOST}_${TS}_pid${PRECHECK_PID}_${_PTAG:-x}.txt"
elif [ -n "$JBOSS_HOME" ]; then
  _HTAG="$(basename "$JBOSS_HOME" 2>/dev/null | tr -c 'A-Za-z0-9' '_' | sed 's/^_*//; s/_*$//')"
  REPORT="/tmp/jboss6_precheck_${_HOST}_${TS}_home_${_HTAG:-x}_${_PTAG:-x}.txt"
else
  REPORT="/tmp/jboss6_precheck_${_HOST}_${TS}.txt"
fi
WORK="$(mktemp -d /tmp/jboss6_precheck.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

CNT_RISK=0; CNT_WARN=0; CNT_OK=0; CNT_INFO=0
if [ -t 1 ]; then
  C_RED=$'\e[1;31m'; C_YEL=$'\e[1;33m'; C_GRN=$'\e[1;32m'; C_BLU=$'\e[1;36m'; C_RST=$'\e[0m'
else
  C_RED=""; C_YEL=""; C_GRN=""; C_BLU=""; C_RST=""
fi
log()     { printf '%s\n' "$*" | tee -a "$REPORT" >/dev/null; printf '%s\n' "$*"; }
_out()    { printf '%s%s%s %s\n' "$1" "$2" "$C_RST" "$3"; printf '%s %s\n' "$2" "$3" >> "$REPORT"; }
risk()    { CNT_RISK=$((CNT_RISK+1)); _out "$C_RED" "[위험]" "$*"; }
warn()    { CNT_WARN=$((CNT_WARN+1)); _out "$C_YEL" "[주의]" "$*"; }
ok()      { CNT_OK=$((CNT_OK+1));     _out "$C_GRN" "[양호]" "$*"; }
info()    { CNT_INFO=$((CNT_INFO+1)); _out "$C_BLU" "[정보]" "$*"; }
detail()  { printf '        %s\n' "$*"; printf '        %s\n' "$*" >> "$REPORT"; }
section() { log ""; log "=================================================================="; log " $*"; log "=================================================================="; }
show()    { while IFS= read -r line; do detail "$line"; done; }

: > "$REPORT"
log "JBoss AS 6 패치 전 보안 사전 점검  |  호스트: $(hostname)  |  일시: $(date '+%F %T')"

if [ "$(id -u)" -ne 0 ]; then
  warn "root 권한이 아닙니다(sudo 없음). 로그/설정/프로세스 정보를 못 읽어 결과가 불완전할 수 있습니다."
fi
if [ "$RUNNING" -eq 0 ] && [ -n "$JBOSS_HOME" ]; then
  warn "지정 폴더(-H) 디스크 기준 점검입니다. 실행 중 프로세스에 연결하지 않았습니다(인스턴스가 꺼져 있을 수 있음)."
  detail "→ 실행 계정·바인딩 주소·원격 디버그처럼 '실행 중'이어야 확인되는 항목은 점검되지 않습니다(그 항목의 '양호'는 실제 안전을 보장하지 않음)."
fi

# 설치 폴더 확인 (JBoss AS 6 = bin/run.jar)
if [ -z "$JBOSS_HOME" ] || { [ ! -f "$JBOSS_HOME/bin/run.jar" ] && [ ! -f "$JBOSS_HOME/bin/run.sh" ]; }; then
  risk "JBoss 설치 폴더를 찾지 못했습니다(bin/run.jar / bin/run.sh 없음). 점검을 진행할 수 없습니다."
  detail "→ 실행 중이면 자동 탐지됩니다. 꺼져 있으면 -H 로 설치 폴더를 지정하세요. 예: sudo bash $0 -H /opt/jboss-6.0.0.M1"
  section "점검 요약"
  log "  [위험] ${CNT_RISK}건   [주의] ${CNT_WARN}건   [양호] ${CNT_OK}건   [정보] ${CNT_INFO}건"
  log ""
  log "  리포트 파일: $REPORT"
  exit 1
fi

PROFILE_DIR="$CONFIG_DIR"
CONF_DIR="$PROFILE_DIR/conf"
DEPLOY_DIR="$PROFILE_DIR/deploy"
LOG_DIR="$PROFILE_DIR/log"

# =====================================================================
section "[1] 버전 / 설치 / 실행 상태"
# =====================================================================
info "설치 폴더: $JBOSS_HOME"
info "프로파일: $PROFILE"
info "인스턴스 폴더: $PROFILE_DIR"
if [ ! -d "$PROFILE_DIR" ]; then
  warn "인스턴스(서버 구성) 폴더가 없습니다: $PROFILE_DIR"
  # 표준 server/ 와 커스텀 domains/ 아래의 실제 인스턴스 후보를 안내
  _avail="$(discover_profiles | sed "s#^$JBOSS_HOME/##" | tr '\n' ' ')"
  if [ -n "$_avail" ]; then
    detail "→ 이 설치에 존재하는 인스턴스: $_avail"
    detail "→ JBOSS6_PROFILE 에 위 이름(또는 전체 경로)을 지정하거나, 비워 두면 자동으로 모두 점검합니다."
  else
    detail "→ server/ · domains/ 아래에서 conf 또는 deploy 폴더를 가진 인스턴스를 찾지 못했습니다. 경로를 확인하세요."
  fi
fi

# 버전 추출 (run.jar MANIFEST → jar-versions.xml → 폴더 이름 순)
VER=""
if command -v unzip >/dev/null 2>&1 && [ -f "$JBOSS_HOME/bin/run.jar" ]; then
  VER="$(unzip -p "$JBOSS_HOME/bin/run.jar" META-INF/MANIFEST.MF 2>/dev/null | sed -n 's/\r//; s/^Implementation-Version:[[:space:]]*//p' | head -n1)"
fi
[ -z "$VER" ] && [ -f "$JBOSS_HOME/jar-versions.xml" ] && VER="$(grep -oE 'JBoss[^"<]*6\.[0-9A-Za-z.]*' "$JBOSS_HOME/jar-versions.xml" 2>/dev/null | head -n1)"
[ -z "$VER" ] && VER="$(basename "$JBOSS_HOME" | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.?[0-9A-Za-z]*' | head -n1)"
if [ -n "$VER" ]; then info "버전 정보: JBoss AS $VER"; else info "버전 정보: JBoss AS 6 (정확한 버전 미상 — run.jar MANIFEST/폴더명에서 확인 실패)"; fi

if [ "$RUNNING" -eq 1 ]; then
  info "실행 모드: 실행 중 (PID $PRECHECK_PID)"
  [ -n "$RUN_USER" ] && info "실행 계정: $RUN_USER"
else
  info "실행 모드: 꺼져 있음(디스크 기준 점검)"
fi

# EOL — 이 점검의 핵심 결론
risk "지원 종료(EOL) 제품입니다. JBoss AS 6(및 상용 EAP 6 계열)은 보안 패치가 제공되지 않습니다. 알려진/미공개 취약점에 그대로 노출됩니다."
detail "→ 근본 대책은 패치가 아니라 '지원되는 WildFly(최신 Final) 또는 JBoss EAP 7/8 로의 교체'입니다."
detail "→ 교체 전까지는 외부 노출 차단(방화벽/프록시 화이트리스트), 관리 포트·엔드포인트 접근 제한, 침해 흔적 상시 모니터링이 필요합니다."

# =====================================================================
section "[2] 위험 엔드포인트 노출 / 기본 관리 계정"
# =====================================================================
if [ ! -d "$DEPLOY_DIR" ]; then
  warn "배포 폴더를 찾지 못했습니다: $DEPLOY_DIR → 엔드포인트 점검을 건너뜁니다(프로파일 경로 확인)."
else
  # jmx-console / web-console 의 web.xml 에서 security-constraint 와 http-method 제한을 확인.
  #  - security-constraint 없음           → 무인증 접근 위험(위험)
  #  - security-constraint 에 http-method 지정(GET/POST 만) → 다른 메서드로 우회 가능(위험, CVE-2010-0738/1428 유형)
  #  - security-constraint 가 있고 http-method 미지정(전체 적용)  → 양호
  check_console() {
    local name="$1" war
    war="$(find "$DEPLOY_DIR" -maxdepth 3 -type d -iname "$name" 2>/dev/null | head -n1)"
    [ -z "$war" ] && war="$(find "$DEPLOY_DIR" -maxdepth 3 -type f -iname "$name" 2>/dev/null | head -n1)"
    if [ -z "$war" ]; then
      ok "$name 배포되지 않음"
      return
    fi
    local webxml=""
    if [ -d "$war" ]; then webxml="$(find "$war" -maxdepth 3 -type f -name 'web.xml' -path '*WEB-INF*' 2>/dev/null | head -n1)"; fi
    if [ -z "$webxml" ] && [ -f "$war" ] && command -v unzip >/dev/null 2>&1; then
      unzip -p "$war" 'WEB-INF/web.xml' > "$WORK/webxml_$name.txt" 2>/dev/null && [ -s "$WORK/webxml_$name.txt" ] && webxml="$WORK/webxml_$name.txt"
    fi
    if [ -z "$webxml" ] || [ ! -s "$webxml" ]; then
      warn "$name 배포됨 — web.xml 을 읽지 못해 인증 설정을 확인하지 못했습니다(수동 확인 필요): $war"
      return
    fi
    if ! grep -q '<security-constraint' "$webxml" 2>/dev/null; then
      risk "$name 에 인증(security-constraint)이 없습니다 → 무인증 접근/코드 실행 위험. 외부 노출 시 매우 위험(사용 안 하면 제거)"
      detail "→ 대상: $war"
    elif grep -q '<http-method>' "$webxml" 2>/dev/null; then
      risk "$name 인증이 특정 HTTP 메서드(GET/POST 등)에만 걸려 있습니다 → 다른 메서드로 인증 우회 가능(무인증 RCE 유형: CVE-2010-0738/CVE-2010-1428 계열)"
      detail "→ web.xml 의 <security-constraint> 에서 <http-method> 제한을 제거해 모든 메서드에 인증을 적용하세요. 대상: $webxml"
    else
      ok "$name 인증이 모든 HTTP 메서드에 적용됨(security-constraint, http-method 미제한)"
    fi
  }
  check_console "jmx-console.war"
  check_console "web-console.war"

  # admin-console
  if find "$DEPLOY_DIR" -maxdepth 3 -iname 'admin-console.war' 2>/dev/null | grep -q .; then
    warn "admin-console 배포됨 → 관리 콘솔. 기본/약한 관리자 계정·외부 노출 여부를 확인하세요(사용 안 하면 제거)."
  else
    ok "admin-console 배포되지 않음"
  fi

  # HTTP Invoker (JMXInvokerServlet/EJBInvokerServlet/readonly) — 역직렬화 RCE 표면(CVE-2017-12149 계열)
  INV="$(find "$DEPLOY_DIR" -maxdepth 2 \( -iname 'httpha-invoker.sar' -o -iname 'http-invoker.sar' \) 2>/dev/null | head -n1)"
  if [ -n "$INV" ]; then
    risk "HTTP Invoker 배포됨(JMXInvokerServlet/EJBInvokerServlet 등) → 역직렬화 RCE 표면(CVE-2017-12149 계열). 외부 노출 시 매우 위험 — 사용하지 않으면 제거하세요."
    detail "→ 대상: $INV"
  else
    ok "HTTP Invoker(httpha-invoker.sar/http-invoker.sar) 배포되지 않음"
  fi

  # 기본/약한 관리 계정 (jmx-console / 콘솔 공통 props)
  : > "$WORK/weakcred.txt"
  # 후보 파일을 중복 없이 모은다(같은 파일이 여러 glob 에 걸리는 것 방지)
  : > "$WORK/credfiles.txt"
  for pf in "$CONF_DIR/props/jmx-console-users.properties" "$DEPLOY_DIR"/*/jmx-console-users.properties "$CONF_DIR/props"/*-users.properties; do
    [ -f "$pf" ] && readlink -f "$pf" 2>/dev/null
  done | sort -u > "$WORK/credfiles.txt"
  while IFS= read -r pf; do
    [ -f "$pf" ] || continue
    # 주석(#)·빈 줄 제외한 실제 계정 줄
    _active="$(grep -vE '^[[:space:]]*(#|$)' "$pf" 2>/dev/null)"
    if [ -n "$_active" ]; then
      if printf '%s\n' "$_active" | grep -qiE '^[[:space:]]*admin[[:space:]]*=[[:space:]]*admin[[:space:]]*$'; then
        echo "기본 계정 admin/admin 활성화: $pf" >> "$WORK/weakcred.txt"
      else
        echo "활성 관리 계정 $(printf '%s\n' "$_active" | grep -c .)개: $pf" >> "$WORK/weakcred.txt"
      fi
    fi
  done < "$WORK/credfiles.txt"
  if grep -q '기본 계정 admin/admin' "$WORK/weakcred.txt" 2>/dev/null; then
    risk "관리 콘솔 기본 계정(admin/admin)이 활성화되어 있습니다 → 즉시 변경 또는 콘솔 제거 필요"
    show < "$WORK/weakcred.txt"
  elif [ -s "$WORK/weakcred.txt" ]; then
    warn "관리 콘솔용 계정 파일에 활성 계정이 있습니다 → 강한 비밀번호 여부·노출 여부 확인"
    show < "$WORK/weakcred.txt"
  else
    ok "jmx-console 기본 계정 파일에서 활성화된 기본/약한 계정을 찾지 못함(파일 없음 또는 모두 주석)"
  fi
fi

# =====================================================================
section "[3] 실행 계정 / 바인딩 / 권한 / 디버그"
# =====================================================================
if [ "$RUNNING" -eq 1 ]; then
  if [ "$RUN_USER" = root ]; then
    risk "JBoss 가 root 계정으로 실행 중입니다 → 침해 시 시스템 전체가 장악됩니다. 전용 일반 계정으로 실행하세요."
  elif [ -n "$RUN_USER" ]; then
    ok "실행 계정이 root 가 아님: $RUN_USER"
  fi
  # 바인딩 주소: -b 0.0.0.0 (모든 인터페이스) + 관리 콘솔/인보커 노출이면 특히 위험
  case "$BIND_ADDR" in
    ""|127.*|localhost) info "바인딩 주소: ${BIND_ADDR:-미지정(기본 localhost)} → 외부 직접 접속은 제한됨(앞단 프록시 경유 확인)" ;;
    0.0.0.0|*) warn "바인딩 주소 -b $BIND_ADDR → 모든/외부 인터페이스에 열려 있을 수 있음. 관리 콘솔·인보커가 외부에서 접근되지 않는지 방화벽으로 확인" ;;
  esac
  # 원격 디버그(JDWP)
  if printf '%s' "$CMDLINE" | grep -qE 'agentlib:jdwp|-Xdebug|-Xrunjdwp'; then
    warn "원격 디버그(JDWP)가 켜진 채 실행 중입니다 → 디버그 포트로 코드 실행이 가능. 운영에서는 끄세요."
    printf '%s' "$CMDLINE" | grep -oE '(agentlib:jdwp|-Xrunjdwp)[^ ]*' | show
  fi
else
  info "실행 중이 아니므로 실행 계정·바인딩·디버그 점검을 건너뜁니다(디스크 기준 점검)."
fi

# 설정 파일 권한 (비밀번호가 들어 있는 파일이 그룹/타인에게 읽히면 위험)
: > "$WORK/perm.txt"
for cf in "$CONF_DIR/login-config.xml" "$CONF_DIR"/props/*-users.properties "$CONF_DIR"/props/*-roles.properties "$CONF_DIR"/*-service.xml; do
  [ -f "$cf" ] || continue
  mode="$(stat -c '%a' "$cf" 2>/dev/null)"
  # 그룹/타인 읽기 비트가 있으면 (끝 두 자리 중 하나라도 4 이상) 후보
  case "$mode" in
    ???) o="${mode:2:1}"; g="${mode:1:1}"
         if [ "${o:-0}" -ge 4 ] 2>/dev/null || [ "${g:-0}" -ge 4 ] 2>/dev/null; then echo "$mode  $cf" >> "$WORK/perm.txt"; fi ;;
  esac
done
if [ -s "$WORK/perm.txt" ]; then
  warn "비밀번호·계정이 담긴 설정 파일이 그룹/타인에게 읽힙니다 → 600(소유자만)으로 제한 권장"
  show < "$WORK/perm.txt"
else
  ok "점검한 설정 파일(login-config.xml, *-users.properties 등)이 그룹/타인에게 노출되지 않음(또는 파일 없음)"
fi

# =====================================================================
section "[4] 침해 흔적 점검 (이미 해킹당했는지)"
# =====================================================================
# 4-1 접근 로그 (JBoss 6 내장 Tomcat/JBossWeb 의 AccessLogValve → log/localhost_access_log.* 등)
LOGS="$WORK/logs.txt"; : > "$LOGS"
if [ -n "$LOG_PATHS" ]; then
  for p in $LOG_PATHS; do
    # shellcheck disable=SC2086
    ls -d -- $p 2>/dev/null
  done >> "$LOGS"
  info "접근 로그 경로를 -l 옵션 값으로 사용: $LOG_PATHS"
else
  [ -d "$LOG_DIR" ] && find "$LOG_DIR" -maxdepth 2 -type f -mtime "-$RECENT_DAYS" \( -name '*access*log*' -o -name 'localhost_access*' \) 2>/dev/null >> "$LOGS"
fi
sort -u "$LOGS" | while read -r f; do
  [ -f "$f" ] || continue; [ "$f" = "$REPORT" ] && continue
  if [ "$RECENT_DAYS" -gt 0 ]; then find "$f" -maxdepth 0 -mtime "-$RECENT_DAYS" 2>/dev/null; else echo "$f"; fi
done > "$WORK/logs2.txt"; mv "$WORK/logs2.txt" "$LOGS"

if [ ! -s "$LOGS" ]; then
  warn "접근 로그 파일을 찾지 못했습니다. 로그 기반 점검을 건너뜁니다. (JBoss 6 은 AccessLogValve 를 켜야 접근 로그가 남음)"
  detail "→ 앞단 프록시(Apache/Nginx) 로그가 있으면 -l 로 지정하세요. 예: sudo bash $0 -H $JBOSS_HOME -l '/var/log/httpd/access_log*'"
else
  info "점검 대상 접근 로그: $(wc -l < "$LOGS")개"
  head -n 10 "$LOGS" | show
  log_cap_note < "$LOGS"
  zg() { while read -r f; do logcat "$f" | grep -hE "$1" 2>/dev/null; done < "$LOGS"; }

  zg '(\.%2e|%2e\.|%2e%2e|%252e|\.\./|\.\.%2f|%c0%ae)' > "$WORK/trav.txt"
  T_ALL=$(wc -l < "$WORK/trav.txt"); T_200=$(grep -cE '" 200 ' "$WORK/trav.txt")
  if [ "$T_200" -gt 0 ]; then
    risk "경로 탐색 시도 중 200(성공) 응답 ${T_200}건 → 침해 가능성. 즉시 상세 분석 필요"
    grep -E '" 200 ' "$WORK/trav.txt" | head -n 5 | show
  elif [ "$T_ALL" -gt 0 ]; then warn "경로 탐색 시도 ${T_ALL}건 (성공 응답 없음) → 스캔 대상이 되고 있음"
  else ok "경로 탐색 시도 흔적 없음"; fi

  zg '(cmd=|exec=|shell=|whoami|/etc/passwd|/bin/(ba)?sh|wget(%20|\+)|curl(%20|\+)|\$\{jndi:|%24%7Bjndi|Runtime\.getRuntime|java\.lang\.ProcessBuilder)' > "$WORK/shell.txt"
  S_200=$(grep -cE '" 200 ' "$WORK/shell.txt")
  if [ "$S_200" -gt 0 ]; then
    risk "명령실행/웹쉘/JNDI 주입 의심 요청 중 200 응답 ${S_200}건"
    grep -E '" 200 ' "$WORK/shell.txt" | head -n 5 | show
  elif [ -s "$WORK/shell.txt" ]; then warn "명령실행/웹쉘/JNDI 주입 의심 요청 $(wc -l < "$WORK/shell.txt")건 (성공 응답 없음)"
  else ok "명령실행/웹쉘/JNDI 주입 의심 요청 흔적 없음"; fi

  # JBoss 를 노리는 잘 알려진 공격 경로 (JMX/EJB 인보커, 관리 콘솔)
  zg '"(GET|POST|HEAD|PUT|OPTIONS|DELETE) /(invoker/(JMXInvokerServlet|EJBInvokerServlet|readonly)|jmx-console|web-console|admin-console|jbossmq-httpil|status)' > "$WORK/jboss.txt"
  J_200=$(grep -cE '" 200 ' "$WORK/jboss.txt")
  if [ "$J_200" -gt 0 ]; then
    risk "JBoss 관리·인보커 경로 요청 중 200 응답 ${J_200}건 → 관리 기능이 웹으로 노출되었을 가능성(무인증 접근 의심)"
    grep -E '" 200 ' "$WORK/jboss.txt" | head -n 5 | show
  elif [ -s "$WORK/jboss.txt" ]; then warn "JBoss 관리·인보커 경로 요청 $(wc -l < "$WORK/jboss.txt")건 (성공 응답 없음) → 스캔 대상"
  else ok "JBoss 관리·인보커 경로 공격 흔적 없음"; fi

  cat "$WORK/trav.txt" "$WORK/shell.txt" "$WORK/jboss.txt" | awk '{print $1}' | sort | uniq -c | sort -rn | head -n 5 > "$WORK/topip.txt"
  [ -s "$WORK/topip.txt" ] && { info "의심 요청 상위 IP (차단 검토용)"; show < "$WORK/topip.txt"; }
fi

# 4-2 배포 폴더(deploy)의 웹쉘 의심 JSP
if [ ! -d "$DEPLOY_DIR" ]; then
  warn "배포 폴더를 찾지 못했습니다. 웹쉘 JSP 점검을 건너뜁니다: $DEPLOY_DIR"
else
  WS_PAT='Runtime\.getRuntime\(\)\.exec|new[[:space:]]+ProcessBuilder|ScriptEngineManager|defineClass[[:space:]]*\(|ProcessImpl|getRuntime\(\)\.exec'
  : > "$WORK/ws.txt"; : > "$WORK/jspfiles.txt"
  find "$DEPLOY_DIR" -type f \( -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.jspf' \) 2>/dev/null > "$WORK/jspfiles.txt"
  [ -s "$WORK/jspfiles.txt" ] && tr '\n' '\0' < "$WORK/jspfiles.txt" | xargs -0 -r grep -lE "$WS_PAT" 2>/dev/null >> "$WORK/ws.txt"
  # 압축(war/ear/sar) 안의 JSP
  ARCH="$WORK/arch.txt"
  find "$DEPLOY_DIR" -type f \( -name '*.war' -o -name '*.ear' -o -name '*.sar' \) 2>/dev/null > "$ARCH"
  ZIPTOOL=""; command -v unzip >/dev/null 2>&1 && ZIPTOOL=unzip
  [ -z "$ZIPTOOL" ] && command -v python3 >/dev/null 2>&1 && ZIPTOOL=python3
  if [ -s "$ARCH" ] && [ -z "$ZIPTOOL" ]; then
    warn "unzip/python3 이 없어 압축된 배포 파일(war/ear) 안의 JSP 를 점검하지 못했습니다."
  elif [ -s "$ARCH" ]; then
    while read -r a; do
      if [ "$ZIPTOOL" = unzip ]; then
        unzip -Z1 "$a" 2>/dev/null | grep -iE '\.jspx?$' | while read -r e; do
          unzip -p "$a" "$e" 2>/dev/null | grep -qE "$WS_PAT" && echo "$a!/$e"
        done
      else
        python3 -I -c '
import re, sys, zipfile
pat = re.compile(sys.argv[2].encode())
try:
    z = zipfile.ZipFile(sys.argv[1])
except Exception:
    sys.exit(0)
for n in z.namelist():
    if n.lower().endswith((".jsp", ".jspx")) and pat.search(z.read(n)):
        print(sys.argv[1] + "!/" + n)' "$a" "${WS_PAT//[[:space:]]/\\s}" 2>/dev/null
      fi
    done < "$ARCH" >> "$WORK/ws.txt"
  fi
  if [ -s "$WORK/ws.txt" ]; then
    risk "배포 폴더에 웹쉘 의심 코드 패턴(명령 실행·클래스 주입) JSP $(wc -l < "$WORK/ws.txt")개 (오탐 가능, 내용 확인 필수)"
    head -n 20 "$WORK/ws.txt" | show
  else
    ok "배포 폴더에 웹쉘 의심 코드 패턴 JSP 없음 (패턴 우회형·컴파일된 클래스형 웹쉘은 탐지 못함)"
  fi
  # 최근 변경된 배포 파일
  : > "$WORK/recent.txt"
  find "$DEPLOY_DIR" -type f -mtime "-$RECENT_DAYS" 2>/dev/null >> "$WORK/recent.txt"
  if [ -s "$WORK/recent.txt" ]; then
    warn "최근 ${RECENT_DAYS}일 내 변경된 배포 파일 $(wc -l < "$WORK/recent.txt")개 → 배포 이력과 대조 필요"
    head -n 20 "$WORK/recent.txt" | while read -r f; do detail "$(ls -l --time-style=+%F_%T "$f" 2>/dev/null)"; done
  else
    ok "최근 ${RECENT_DAYS}일 내 변경된 배포 파일 없음"
  fi
fi

# 4-2b 추가 지정 웹 폴더(-W)의 웹쉘 점검 — 파일 기반이라 인스턴스가 꺼져 있어도 동작
if [ -n "$WEBROOTS_ARG" ]; then
  WS_PAT_WR='Runtime\.getRuntime\(\)\.exec|new[[:space:]]+ProcessBuilder|ScriptEngineManager|defineClass[[:space:]]*\(|ProcessImpl|getRuntime\(\)\.exec'
  : > "$WORK/wr_jsp.txt"; : > "$WORK/wr_ws.txt"; WR_MISSING=""
  for wr in $WEBROOTS_ARG; do
    wr="${wr%/}"
    if [ ! -d "$wr" ]; then WR_MISSING="$WR_MISSING $wr"; continue; fi
    find "$wr" -type f \( -iname '*.jsp' -o -iname '*.jspx' -o -iname '*.jspf' \) 2>/dev/null >> "$WORK/wr_jsp.txt"
  done
  [ -n "$WR_MISSING" ] && warn "추가 지정 웹 폴더가 없습니다(건너뜀):$WR_MISSING  (실제 서비스되는 폴더 경로 확인)"
  WR_JSPN=0; [ -s "$WORK/wr_jsp.txt" ] && WR_JSPN=$(wc -l < "$WORK/wr_jsp.txt")
  info "추가 지정 웹 폴더 웹쉘 점검(JSP ${WR_JSPN}개): $WEBROOTS_ARG"
  [ -s "$WORK/wr_jsp.txt" ] && tr '\n' '\0' < "$WORK/wr_jsp.txt" | xargs -0 -r grep -lE "$WS_PAT_WR" 2>/dev/null >> "$WORK/wr_ws.txt"
  if [ -s "$WORK/wr_ws.txt" ]; then
    risk "추가 지정 웹 폴더에서 웹쉘 의심 코드 패턴 JSP $(wc -l < "$WORK/wr_ws.txt")개 (오탐 가능, 내용 확인 필수)"
    head -n 20 "$WORK/wr_ws.txt" | show
  elif [ "$WR_JSPN" -gt 0 ]; then
    ok "추가 지정 웹 폴더에 웹쉘 의심 코드 패턴 JSP 없음 (패턴 우회형·컴파일된 클래스형 웹쉘은 탐지 못함 → 전용 도구 병행 권장)"
  fi
  : > "$WORK/wr_recent.txt"
  if [ "$RECENT_DAYS" -gt 0 ] && [ -s "$WORK/wr_jsp.txt" ]; then
    while read -r f; do find "$f" -maxdepth 0 -mtime "-$RECENT_DAYS" 2>/dev/null; done < "$WORK/wr_jsp.txt" >> "$WORK/wr_recent.txt"
  fi
  if [ -s "$WORK/wr_recent.txt" ]; then
    warn "추가 지정 웹 폴더에 최근 ${RECENT_DAYS}일 내 변경된 JSP $(wc -l < "$WORK/wr_recent.txt")개 → 정상 배포 이력과 대조(정상 배포가 아니면 웹쉘 의심)"
    head -n 20 "$WORK/wr_recent.txt" | while read -r f; do detail "$(ls -l --time-style=+%F_%T "$f" 2>/dev/null)"; done
  fi
fi

# 4-3 server.log 의 공격·침해 흔적
SLOGS_F="$WORK/slogs.txt"; : > "$SLOGS_F"
[ -d "$LOG_DIR" ] && find "$LOG_DIR" -maxdepth 3 -type f -mtime "-$RECENT_DAYS" -name 'server.log*' 2>/dev/null >> "$SLOGS_F"
if [ -n "$SERVER_LOG_PATHS" ]; then
  for p in $SERVER_LOG_PATHS; do
    # shellcheck disable=SC2086
    ls -d -- $p 2>/dev/null
  done > "$WORK/slogs_s.txt"
  if [ -s "$WORK/slogs_s.txt" ]; then
    info "서버 로그 경로를 -s 옵션 값으로 추가: $SERVER_LOG_PATHS ($(wc -l < "$WORK/slogs_s.txt")개)"
    cat "$WORK/slogs_s.txt" >> "$SLOGS_F"
  else
    warn "-s 옵션으로 지정한 서버 로그 경로에 파일이 없습니다: $SERVER_LOG_PATHS (경로·와일드카드 확인)"
  fi
fi
SLOGS="$(sort -u "$SLOGS_F" | while read -r f; do
  [ -f "$f" ] || continue
  if [ "$RECENT_DAYS" -gt 0 ]; then find "$f" -maxdepth 0 -mtime "-$RECENT_DAYS" 2>/dev/null; else echo "$f"; fi
done)"
if [ -z "$SLOGS" ]; then
  warn "server.log 를 찾지 못했습니다. 로그 기반 공격 흔적 점검을 건너뜁니다. (찾아본 곳: $LOG_DIR 아래 3단계)"
  detail "→ 다른 곳에 있으면 -s 옵션(에이전트는 JBOSS6_SERVER_LOG_PATHS)으로 지정하세요. 예: -s '/applog/jboss/server.log*'"
  detail "→ 인스턴스마다 경로가 다르면 %P(인스턴스 이름)를 쓰세요. 예: -s '$JBOSS_HOME/domains/%P/logs/waslog/*.log'"
else
  info "점검 대상 server.log: $(printf '%s\n' "$SLOGS" | wc -l)개"
  printf '%s\n' "$SLOGS" | head -n 10 | show
  log_cap_note <<< "$SLOGS"
  # 역직렬화 가젯 / 표현식 주입(JNDI) / 인보커 역직렬화 흔적
  GAD_PAT='InvokerTransformer|TemplatesImpl|ysoserial|ChainedTransformer|JdbcRowSetImpl|ReadOnlyAccessFilter|MarshalledInvocation'
  EXPR_PAT='\$\{jndi:|\$\{(lower|upper|env|sys|script|url|base64|date):|\$\{::-|%24%7bjndi'

  # 로그를 한 번만 읽어(크기 상한 적용) 하나의 스트림으로 만들어 두고 여러 번 분석 (원본 재읽기 방지)
  ALLLOG="$WORK/alllog.txt"
  while IFS= read -r f; do logcat "$f"; done <<< "$SLOGS" > "$ALLLOG"
  EXCL='VM Arguments|Command line argument|-Djdk\.serial'

  # 흔적이 난 '로그 레코드 전체'(여러 줄 스택트레이스 포함)를 보여주는 헬퍼.
  #   - 복잡한 정규식 매칭은 grep 이 처리(이식성 안전), awk 는 매칭 줄이 속한 레코드(시작~다음 레코드 직전)를 출력.
  #   - 레코드 시작 = 'HH:MM:SS,mmm' / 'YYYY-MM-DD' / 'DD-Mon-YYYY' 로 시작하는 줄.
  tracegrep() { # $1=ERE 패턴, $2=최대 레코드 수(기본 3)
    grep -niE "$1" "$ALLLOG" 2>/dev/null | grep -vE "$EXCL" | cut -d: -f1 > "$WORK/_anchors.txt"
    [ -s "$WORK/_anchors.txt" ] || return 0
    awk -v anchors="$WORK/_anchors.txt" -v maxblk="${2:-3}" -v maxln=25 '
      function isrec(l){ return l ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9],/ || l ~ /^[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]/ || l ~ /^[0-9][0-9]-[A-Za-z][A-Za-z][A-Za-z]-[0-9][0-9][0-9][0-9]/ }
      function endrec(){
        if(curhit && !(start in seen)){ seen[start]=1
          if(blk<maxblk){ blk++; m=(rn<maxln?rn:maxln); for(k=1;k<=m;k++) print rbuf[k]
            if(rn>maxln) print "   …("(rn-maxln)" 줄 더 — 원문 로그 참조)"; print "   ────────" }
          else more++ }
        rn=0; curhit=0
      }
      BEGIN{ while((getline x<anchors)>0) A[x+0]=1; start=1 }
      { if(isrec($0)){ endrec(); start=NR } rn++; if(rn<=maxln) rbuf[rn]=$0; if((NR+0) in A) curhit=1 }
      END{ endrec(); if(more>0) print "   (그 외 "more"개 레코드 더 — 원문 로그 참조)" }
    ' "$ALLLOG"
  }

  # (1) 역직렬화 공격 가젯 / 인보커 역직렬화(InvalidClassException 포함) → 위험
  G_N=$(grep -hiE "$GAD_PAT|InvalidClassException" "$ALLLOG" 2>/dev/null | grep -vcE "$EXCL")
  if [ "${G_N:-0}" -gt 0 ]; then
    risk "server.log 에 역직렬화 공격 가젯/인보커 역직렬화 흔적 ${G_N}건 → 침해 의심(CVE-2017-12149 계열 포함). 즉시 상세 분석 필요"
    detail "[무엇] 자바 역직렬화 가젯(InvokerTransformer 등)·JBoss 인보커 역직렬화(ReadOnlyAccessFilter/MarshalledInvocation) 흔적. 성공 시 원격코드실행(RCE)."
    _kw=$(grep -hoiE "$GAD_PAT|InvalidClassException" "$ALLLOG" 2>/dev/null | tr 'A-Z' 'a-z' | sort | uniq -c | sort -rn | head -n 8 | awk '{c=$1;$1="";sub(/^ /,"");printf "%s×%s  ",$0,c}')
    [ -n "$_kw" ] && detail "[탐지 유형] $_kw"
    detail "[트레이스 — 최대 3건·각 25줄, 'Caused by'·'at ...' 로 호출 경로 확인]"
    tracegrep "$GAD_PAT|InvalidClassException" 3 | show
  else
    ok "server.log 에 역직렬화 공격 가젯 흔적 없음"
  fi

  # (2) 표현식 주입(JNDI/Log4Shell 등) → 위험
  E_N=$(grep -hiE "$EXPR_PAT" "$ALLLOG" 2>/dev/null | grep -vcE "$EXCL")
  if [ "${E_N:-0}" -gt 0 ]; then
    risk "server.log 에 표현식 주입(JNDI 등) 흔적 ${E_N}건 → 침해 의심. 즉시 상세 분석 필요"
    detail "[무엇] \${jndi:...} 같은 표현식 주입(Log4Shell 계열). 성공 시 원격코드실행(RCE)."
    detail "[트레이스 — 최대 3건·각 25줄]"
    tracegrep "$EXPR_PAT" 3 | show
  else
    ok "server.log 에 표현식 주입(JNDI 등) 흔적 없음"
  fi

  # (3) 기타 심각 오류(ERROR/FATAL/SEVERE·예외) 요약 → 침해 무관도 많지만, 급증·낯선 예외는 조사 가치
  ERR_N=$(grep -ciE '(^|[[:space:]])(ERROR|FATAL|SEVERE)([[:space:]]|:)' "$ALLLOG" 2>/dev/null)
  if [ "${ERR_N:-0}" -gt 0 ]; then
    info "기타 심각 오류(ERROR/FATAL/SEVERE) ${ERR_N}건 — 예외 유형 분포(상위 10)"
    grep -hoE '([a-zA-Z_][a-zA-Z0-9_]*\.)+[A-Z][A-Za-z0-9_]*(Exception|Error)' "$ALLLOG" 2>/dev/null | sort | uniq -c | sort -rn | head -n 10 | show
    detail "→ 낯선 예외가 급증하면 공격·오작동 신호일 수 있습니다. 필요한 예외의 전체 트레이스는 원문 로그에서 확인하세요."
  fi
fi

# 4-4 실행 계정의 크론탭 지속성(persistence) 흔적
if [ "$RUNNING" -eq 1 ] && [ -n "$RUN_USER" ] && [ "$RUN_USER" != root ] && command -v crontab >/dev/null 2>&1; then
  CRON="$(crontab -l -u "$RUN_USER" 2>/dev/null | grep -vE '^[[:space:]]*(#|$)')"
  if printf '%s' "$CRON" | grep -qE 'curl|wget|/bin/(ba)?sh|nc |ncat|/dev/tcp/|base64|python -c|perl -e'; then
    risk "실행 계정($RUN_USER) 크론탭에 의심 명령(다운로드/역방향 쉘 유형)이 있습니다 → 지속성(백도어) 의심"
    printf '%s\n' "$CRON" | grep -E 'curl|wget|/bin/(ba)?sh|nc |ncat|/dev/tcp/|base64|python -c|perl -e' | show
  elif [ -n "$CRON" ]; then
    info "실행 계정($RUN_USER) 크론탭 항목 $(printf '%s\n' "$CRON" | grep -c .)개 (내용 확인 권장)"
  else
    ok "실행 계정($RUN_USER) 크론탭에 등록된 작업 없음"
  fi
fi

# =====================================================================
section "점검 요약"
# =====================================================================
log "  [위험] ${CNT_RISK}건   [주의] ${CNT_WARN}건   [양호] ${CNT_OK}건   [정보] ${CNT_INFO}건"
log ""
log "  ※ 이 결과는 '알려진 패턴' 기준이며 안전을 보증하지 않습니다."
log "    - JBoss AS 6 은 '지원 종료(EOL)' 제품입니다. 설정 보완은 임시 조치이며, 근본 대책은 지원되는 WildFly/EAP 로의 교체입니다."
log "    - [위험] 중 침해 흔적(로그 200 응답, 웹쉘, 역직렬화 흔적)이 있으면 설정 보완보다 침해사고 대응이 우선입니다."
log "    - 꺼져 있는 인스턴스는 디스크 기준 점검이라 실행 계정·바인딩·관리 콘솔 노출은 확인되지 않습니다."
log ""
log "  리포트 파일: $REPORT"
