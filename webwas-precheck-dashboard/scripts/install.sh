#!/usr/bin/env bash
# =====================================================================
#  install.sh - Web/WAS(Apache·WildFly·Tomcat) 사전점검 에이전트 설치/삭제
#
#  설치:  sudo bash install.sh <대시보드주소> <에이전트이름> [--ca-cert CA파일]
#         예) sudo bash install.sh https://dashboard.example.com/webwas-precheck was01
#         → 토큰은 실행 중에 물어봅니다(화면에 표시되지 않음).
#           자동화할 때는 환경변수 PRECHECK_AGENT_TOKEN 으로 넘길 수 있습니다.
#  삭제:  sudo bash install.sh --uninstall
#
#  하는 일
#   1) /opt/webwas-precheck-agent 에 webwas-precheck-agent.sh 와 점검 스크립트 3개
#      (apache_precheck.sh, wildfly_precheck.sh, tomcat_precheck.sh, nginx_precheck.sh, jboss6_precheck.sh) 설치
#      (install.sh 와 같은 폴더에 파일이 있으면 그것을, 없으면 대시보드에서 받음)
#      어떤 제품을 점검할지는 에이전트가 점검할 때마다 실행 중인 프로세스로 자동 판단(PRODUCTS=auto)
#   2) /etc/webwas-precheck-agent.conf 생성 (권한 600, 토큰 저장)
#   3) 대시보드 연결 확인
#   4) 1분마다 실행되도록 등록 (systemd 타이머, 없으면 /etc/cron.d)
# =====================================================================
set -u

DEST=/opt/webwas-precheck-agent
CONF=/etc/webwas-precheck-agent.conf
UNIT_DIR=/etc/systemd/system
CRON_FILE=/etc/cron.d/webwas-precheck-agent

say() { printf '[설치] %s\n' "$*"; }
die() { printf '[설치 실패] %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "root 로 실행하세요:  sudo bash $0 ..."

has_systemd() { command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }

if [ "${1:-}" = "--uninstall" ]; then
  if has_systemd; then
    systemctl disable --now webwas-precheck-agent.timer >/dev/null 2>&1
    rm -f "$UNIT_DIR/webwas-precheck-agent.timer" "$UNIT_DIR/webwas-precheck-agent.service"
    systemctl daemon-reload
  fi
  rm -f "$CRON_FILE"
  rm -rf "$DEST" "$CONF"
  say "삭제했습니다. (대시보드의 에이전트 목록에서도 삭제하세요)"
  exit 0
fi

URL="${1:-}"; NAME="${2:-}"; shift 2 2>/dev/null
CA_CERT=""
while [ $# -gt 0 ]; do
  case "$1" in
    --ca-cert) CA_CERT="${2:-}"; shift 2 ;;
    *) die "알 수 없는 옵션: $1" ;;
  esac
done
[ -n "$URL" ] && [ -n "$NAME" ] || die "사용법: sudo bash $0 <대시보드주소> <에이전트이름> [--ca-cert CA파일]"
URL="${URL%/}"
[[ "$URL" =~ ^https?:// ]] || die "대시보드 주소는 http:// 또는 https:// 로 시작해야 합니다."
# 이름: 영문/숫자/._- 2~40자, 영문·숫자로 시작. 밑줄(_)은 되지만 파일명 구분자와 겹치는 연속 밑줄(__)은 불가 (대시보드와 같은 규칙)
{ [[ "$NAME" =~ ^[A-Za-z0-9][A-Za-z0-9._-]{1,39}$ ]] && [[ "$NAME" != *__* ]]; } || die "에이전트 이름이 올바르지 않습니다: $NAME (영문/숫자/._- 2~40자, 영문·숫자로 시작, 연속 밑줄 '__' 불가)"
[ -z "$CA_CERT" ] || [ -r "$CA_CERT" ] || die "CA 파일을 읽을 수 없습니다: $CA_CERT"
command -v curl >/dev/null 2>&1 || die "curl 이 필요합니다. (yum install curl / apt install curl)"
command -v flock >/dev/null 2>&1 || die "flock 이 필요합니다. (util-linux 패키지)"
[[ "$URL" == http://* ]] && say "주의: http 로 연결합니다. 토큰과 점검 결과가 암호화되지 않으므로 https 사용을 권장합니다."

TOKEN="${PRECHECK_AGENT_TOKEN:-}"
if [ -z "$TOKEN" ]; then
  printf '대시보드에서 받은 에이전트 토큰을 붙여 넣고 Enter: '
  read -rs TOKEN; echo
fi
[ -n "$TOKEN" ] || die "토큰이 비어 있습니다."

TMP="$(mktemp -d)"; trap 'rm -rf "$TMP"' EXIT
HERE="$(cd "$(dirname "$0")" && pwd)"
for f in webwas-precheck-agent.sh apache_precheck.sh wildfly_precheck.sh tomcat_precheck.sh nginx_precheck.sh jboss6_precheck.sh; do
  if [ -f "$HERE/$f" ]; then
    cp "$HERE/$f" "$TMP/$f"
    say "$f : 같은 폴더의 파일 사용"
  else
    curl -fsS --connect-timeout 10 ${CA_CERT:+--cacert "$CA_CERT"} -o "$TMP/$f" "$URL/agent-api/files/$f" \
      || die "$f 를 대시보드에서 받지 못했습니다: $URL/agent-api/files/$f"
    say "$f : 대시보드에서 받음"
  fi
  head -c 2 "$TMP/$f" | grep -q '#!' || die "$f 가 스크립트 파일이 아닙니다. 대시보드 주소를 확인하세요."
  bash -n "$TMP/$f" || die "$f 문법 오류"
done

mkdir -p "$DEST"
chmod 700 "$DEST"
install -m 700 "$TMP/webwas-precheck-agent.sh" "$DEST/webwas-precheck-agent.sh"
for f in apache_precheck.sh wildfly_precheck.sh tomcat_precheck.sh nginx_precheck.sh jboss6_precheck.sh; do install -m 700 "$TMP/$f" "$DEST/$f"; done

# 기존 설정의 선택 항목은 유지
OLD_RECENT=""; OLD_TIMEOUT=""; OLD_PRODUCTS=""; OLD_A=""; OLD_W=""; OLD_T=""; OLD_N=""; OLD_WS=""; OLD_TS=""; OLD_WE=""; OLD_WR=""
OLD_JH=""; OLD_JP=""; OLD_JL=""; OLD_JS=""; OLD_JW=""
if [ -r "$CONF" ]; then
  OLD_RECENT="$(sed -n 's/^RECENT_DAYS=//p' "$CONF" | tail -n1)"
  OLD_TIMEOUT="$(sed -n 's/^RUN_TIMEOUT=//p' "$CONF" | tail -n1)"
  OLD_PRODUCTS="$(sed -n 's/^PRODUCTS=//p' "$CONF" | tail -n1)"
  OLD_A="$(sed -n 's/^APACHE_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_W="$(sed -n 's/^WILDFLY_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_T="$(sed -n 's/^TOMCAT_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_N="$(sed -n 's/^NGINX_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_WS="$(sed -n 's/^WILDFLY_SERVER_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_TS="$(sed -n 's/^TOMCAT_SERVER_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_WE="$(sed -n 's/^WILDFLY_EXTRA_HOMES=//p' "$CONF" | tail -n1)"
  OLD_WR="$(sed -n 's/^WILDFLY_WEBROOTS=//p' "$CONF" | tail -n1)"
  OLD_JH="$(sed -n 's/^JBOSS6_HOME=//p' "$CONF" | tail -n1)"
  OLD_JP="$(sed -n 's/^JBOSS6_PROFILE=//p' "$CONF" | tail -n1)"
  OLD_JL="$(sed -n 's/^JBOSS6_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_JS="$(sed -n 's/^JBOSS6_SERVER_LOG_PATHS=//p' "$CONF" | tail -n1)"
  OLD_JW="$(sed -n 's/^JBOSS6_WEBROOTS=//p' "$CONF" | tail -n1)"
  cp -p "$CONF" "$CONF.bak"
fi
q() { printf "'%s'" "$(printf '%s' "$1" | sed "s/'/'\\\\''/g")"; }
umask 077
cat > "$CONF" <<EOF
# webwas-precheck-agent 설정 (install.sh 가 생성, 권한 600)
DASHBOARD_URL=$(q "$URL")
AGENT_NAME=$(q "$NAME")
AGENT_TOKEN=$(q "$TOKEN")
CA_CERT=$(q "$CA_CERT")
# 제품 하나 점검 최대 실행 시간(초)
RUN_TIMEOUT=${OLD_TIMEOUT:-3600}
# 점검할 제품: auto = 실행 중인 Apache/WildFly/Tomcat/Nginx 자동 탐지 (꺼져 있는 제품도 점검하려면 "apache tomcat" 처럼 지정)
PRODUCTS=${OLD_PRODUCTS:-auto}
# 점검 스크립트 -d (최근 변경 파일 점검 기간, 일)
RECENT_DAYS=${OLD_RECENT:-30}
# 접근 로그 경로를 직접 지정할 때만 (제품별 -l 값). 예: '/logs/apache/access_log*'
APACHE_LOG_PATHS=${OLD_A:-}
WILDFLY_LOG_PATHS=${OLD_W:-}
TOMCAT_LOG_PATHS=${OLD_T:-}
NGINX_LOG_PATHS=${OLD_N:-}
# 서버 로그가 표준 위치가 아닐 때만 (제품별 -s 값, 자동 탐색에 더해서 읽음). 예: '/applog/wildfly/server.log*'
WILDFLY_SERVER_LOG_PATHS=${OLD_WS:-}
TOMCAT_SERVER_LOG_PATHS=${OLD_TS:-}
# 꺼져 있는/대기(standby) WildFly 설치 폴더도 추가로 점검할 때만 (공백으로 여러 개). 예: '/opt/wildfly-standby1 /opt/wildfly-standby2'
# 실행 중 인스턴스에 더해 '디스크 기준'으로 점검함(실행 계정·포트·관리 콘솔 노출 등 실행 중이어야 보는 항목은 제외).
WILDFLY_EXTRA_HOMES=${OLD_WE:-}
# 실제 서비스되는 웹 폴더를 웹쉘 추가 점검할 때만 (공백으로 여러 개). 배포 폴더가 비표준 위치라 자동 탐지가 안 될 때.
# 예: '/WAS_DATA/webRoot/serpcshome /PRJ/PORTAL/serphome/src/scms'
WILDFLY_WEBROOTS=${OLD_WR:-}
# 구형 JBoss AS 6(run.jar/org.jboss.Main 로 기동, WildFly 와 다른 EOL 제품) 점검용 (지정할 때만).
# JBOSS6_HOME 를 지정하면 꺼져 있어도 jboss6 점검이 자동 포함됨(디스크 기준). 예: '/opt/jboss-6.0.0.M1'
JBOSS6_HOME=${OLD_JH:-}
# 점검할 서버 프로파일(기본 default). 예: 'production'
JBOSS6_PROFILE=${OLD_JP:-}
# 접근 로그/서버 로그가 표준 위치가 아닐 때만 (jboss6 -l / -s 값)
JBOSS6_LOG_PATHS=${OLD_JL:-}
JBOSS6_SERVER_LOG_PATHS=${OLD_JS:-}
# 실제 서비스되는 웹 폴더를 웹쉘 추가 점검할 때만 (공백으로 여러 개)
JBOSS6_WEBROOTS=${OLD_JW:-}
EOF
chmod 600 "$CONF"
say "설정 파일 작성: $CONF"

say "대시보드 연결 확인 중..."
"$DEST/webwas-precheck-agent.sh" test || die "대시보드에 연결하지 못했습니다. 주소·이름·토큰과 방화벽(이 서버 → 대시보드)을 확인하세요. 다시 설치하면 됩니다."

if has_systemd; then
  cat > "$UNIT_DIR/webwas-precheck-agent.service" <<EOF
[Unit]
Description=Web/WAS precheck agent (poll dashboard, run apache/wildfly/tomcat/nginx precheck scripts when requested)
After=network-online.target

[Service]
Type=oneshot
ExecStart=$DEST/webwas-precheck-agent.sh poll
# 점검 스크립트가 실제 /tmp, /proc, 웹 로그를 봐야 하므로 PrivateTmp 등 격리 옵션을 쓰지 않음
Nice=10
IOSchedulingClass=idle
EOF
  cat > "$UNIT_DIR/webwas-precheck-agent.timer" <<EOF
[Unit]
Description=Run Web/WAS precheck agent every minute

[Timer]
OnBootSec=2min
OnUnitActiveSec=60s
AccuracySec=10s

[Install]
WantedBy=timers.target
EOF
  systemctl daemon-reload
  systemctl enable --now webwas-precheck-agent.timer >/dev/null 2>&1 || die "systemd 타이머 등록 실패"
  rm -f "$CRON_FILE"
  say "systemd 타이머 등록 완료 (상태 확인: systemctl status webwas-precheck-agent.timer / 로그: journalctl -u webwas-precheck-agent)"
else
  printf '# Web/WAS 사전점검 에이전트: 1분마다 대시보드 확인\n* * * * * root %s/webwas-precheck-agent.sh poll >>/var/log/webwas-precheck-agent.log 2>&1\n' "$DEST" > "$CRON_FILE"
  chmod 644 "$CRON_FILE"
  say "cron 등록 완료: $CRON_FILE (로그: /var/log/webwas-precheck-agent.log)"
fi

say "설치 완료. 1~2분 안에 대시보드 에이전트 목록에 '온라인'으로 표시됩니다."
say "바로 점검하려면: 대시보드에서 [지금 점검]  또는  sudo $DEST/webwas-precheck-agent.sh run"
