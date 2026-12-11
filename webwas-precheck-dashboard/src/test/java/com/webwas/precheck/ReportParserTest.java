package com.webwas.precheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.InputStream;
import java.nio.charset.Charset;
import org.junit.jupiter.api.Test;

/**
 * 테스트 리포트는 모두 공식 배포본(GitHub 릴리스 zip)을 실제로 띄우고 scripts/wildfly_precheck.sh 를 실행해 얻은 것:
 *   WF26 = 26.1.3.Final (wildfly 계정, 기본 설정)
 *   WF31 = 31.0.1.Final (wildfly 계정, 접근 로그 켬 + 시험용 공격 요청 + 웹쉘 패턴 문자열만 든 시험용 JSP 배포)
 *   WF34 = 34.0.1.Final (꺼진 상태에서 -H 로 점검, 관리 인터페이스를 설정 파일에서 0.0.0.0 으로 바꿈)
 *   WF40 = 40.0.1.Final (root 실행, admin/admin 관리 계정, --debug 127.0.0.1:8787)
 *   WF41 = 41.0.1.Final (wildfly 계정, 기본 설정)
 */
class ReportParserTest {
    static final String WF26 = "wildfly_precheck_vm_20261016_050340_pid4068.txt";
    static final String WF41 = "wildfly_precheck_vm_20261016_050342_pid4072.txt";
    static final String WF31 = "wildfly_precheck_vm_20261016_050344_pid4154.txt";
    static final String WF40 = "wildfly_precheck_vm_20261016_050346_pid8481.txt";
    static final String WF34 = "wildfly_precheck_vm_20261016_050357.txt";

    static String resource(String name) throws Exception {
        try (InputStream in = ReportParserTest.class.getResourceAsStream("/" + name)) {
            assertNotNull(in, name);
            return ReportParser.decode(in.readAllBytes());
        }
    }

    static Report load(String name) throws Exception {
        return ReportParser.parse(name, resource(name));
    }

    @Test
    void parsesAgentNameWithUnderscore() throws Exception {
        // 에이전트 이름에 밑줄이 있어도 'agent-<이름>__' 의 '__' 에서 정확히 끊어 source 를 읽어야 함
        String body = resource(WF41);
        assertEquals("web_01", ReportParser.parse("agent-web_01__wildfly_precheck_vm_20261016_050342_pid4072.txt", body).source);
        assertEquals("HAPPY_a.1", ReportParser.parse("agent-HAPPY_a.1__wildfly_precheck_vm_20261016_050342_pid4072.txt", body).source);
        // 호스트에 밑줄이 있어도 구분자(__)는 첫 번째 것
        Report r = ReportParser.parse("agent-web_01__wildfly_precheck_vm_20261016_050342_pid4072.txt", body);
        assertEquals("vm", r.host);
        assertEquals("wildfly", r.product.id);
    }

    @Test
    void parsesLatestFinalReport() throws Exception {
        Report r = load(WF41);
        assertEquals("vm", r.host);
        assertEquals("2026-10-16 05:03:42", r.checkedAt);
        assertEquals("4072", r.pid);
        assertEquals("41.0.1.Final", r.version);
        assertEquals("/opt/wf-test/wildfly-41.0.1.Final", r.binary);
        assertEquals("ZIP", r.installType);
        assertEquals("standalone", r.runMode);
        assertEquals("wildfly", r.runUser);
        assertEquals(777, r.moduleCount);
        assertEquals(java.util.List.of("192.0.2.2"), r.ips);
        assertEquals("/opt/wf-test/wildfly-41.0.1.Final/standalone/configuration/standalone.xml", r.mainConfig);
        assertEquals("standalone.xml", r.confMethodShort());
        assertFalse(r.eol);
        assertTrue(r.summaryFound);
        assertEquals(0, r.risk);
        assertEquals(6, r.warn);

        // OSV 에 수정 버전이 없는 Undertow CVE 1건만 해당 (moderate → [주의])
        assertEquals(1, r.cves.stream().filter(c -> c.applicable).count());
        Report.Cve c = r.cves.stream().filter(x -> x.applicable).findFirst().orElseThrow();
        assertEquals("CVE-2026-3260", c.id);
        assertEquals("moderate", c.severity);
        assertEquals("undertow-core 0~수정 버전 없음", c.affected);
        assertEquals("undertow-core 2.4.3.Final 설치됨", c.condition);
        assertEquals("GHSA-3x3v-w654-m28m", c.advisory);
        // WildFly 40 이상의 undertow-servlet 은 다른 프로젝트(io.undertow.ee) → 옛 CVE 미해당
        Report.Cve na = r.cves.stream().filter(x -> x.id.equals("CVE-2019-10184")).findFirst().orElseThrow();
        assertFalse(na.applicable);
        assertEquals("io.undertow:undertow-servlet", na.condition);

        // 이전에 배포했던 앱의 남은 파일(data/content)·임시 폴더 파일은 [주의] → "확인 필요"
        assertEquals("check", r.intrusionStatus());
        // 접근 로그가 없는 것은 침해 흔적이 아니라 점검 누락 (기본값) → 데이터 경고
        assertTrue(r.dataQuality.stream().anyMatch(d -> d.contains("접근 로그")), r.dataQuality.toString());
        assertEquals("warn", r.status());
    }

    @Test
    void oldJavaxVersionHasManyCves() throws Exception {
        Report r = load(WF26);
        assertEquals("26.1.3.Final", r.version);
        assertTrue(r.eol, "WildFly 26 은 javax(Java EE 8) 계열");
        assertEquals(27, r.cves.stream().filter(c -> c.applicable).count());
        Report.Cve wf = r.cves.stream().filter(x -> x.id.equals("CVE-2022-1278")).findFirst().orElseThrow();
        assertEquals("high", wf.severity);
        assertEquals("WildFly 0~27.0.0.Beta1 미만", wf.affected);
        assertEquals("WildFly 26.1.3.Final 설치됨", wf.condition);
        assertEquals("risk", r.status());
        assertTrue(ReportParser.compareVersions(r.version, "41.0.1.Final") < 0);
    }

    @Test
    void detectsWeakAdminPasswordAndRoot() throws Exception {
        Report r = load(WF40);
        assertEquals("40.0.1.Final", r.version);
        assertEquals("root", r.runUser);
        assertTrue(r.findings.stream().anyMatch(f -> "3".equals(f.section) && "risk".equals(f.level)
                && f.text.startsWith("관리 계정에 추측하기 쉬운 비밀번호 사용: admin")));
        assertTrue(r.findings.stream().anyMatch(f -> "3".equals(f.section) && "warn".equals(f.level)
                && f.text.startsWith("원격 디버그(JDWP) 옵션이 켜져 있음")));
        assertEquals(2, r.risk);
    }

    @Test
    void detectsCompromiseTracesInDemoInstance() throws Exception {
        Report r = load(WF31);
        assertTrue(r.compromiseSuspected());
        assertEquals("compromise", r.status());
        Report.Finding ws = r.findings.stream().filter(f -> f.text.startsWith("웹쉘 의심 코드 패턴")).findFirst().orElseThrow();
        assertEquals("4", ws.section);
        assertTrue(ws.details.get(0).endsWith("shop.war!/upload.jsp"), ws.details.toString());
        Report.Finding req = r.findings.stream().filter(f -> f.text.startsWith("명령실행/웹쉘/JNDI 주입 의심 요청 중 200")).findFirst().orElseThrow();
        assertEquals(2, req.details.size());
        assertTrue(r.section4Raw.stream().anyMatch(l -> l.contains("access_log.log")));
        assertTrue(r.dataQuality.isEmpty(), r.dataQuality.toString());
    }

    @Test
    void stoppedServerUsesConfigFile() throws Exception {
        Report r = load(WF34);
        assertNull(r.pid);
        assertNull(r.runUser);
        assertTrue(r.findings.stream().anyMatch(f -> "risk".equals(f.level)
                && f.text.startsWith("관리 인터페이스 바인드 주소가 0.0.0.0 (설정 기준)")));
        assertTrue(r.findings.stream().anyMatch(f -> "warn".equals(f.level)
                && f.text.startsWith("애플리케이션 계정에 추측하기 쉬운 비밀번호 사용: appuser")));
    }

    /** 서버 구분에 PID 를 쓰지 않음: 같은 설치 폴더면 같은 인스턴스, 인스턴스 구분(서버 폴더·설정)이 다르면 다른 인스턴스 */
    @Test
    void instanceKeyIgnoresPid() {
        String head = "WildFly 패치 전 보안 사전 점검  |  호스트: was07  |  일시: 2026-10-16 09:00:00\n"
                + "==================================================================\n"
                + " [1] 버전 및 설치 방식 확인\n"
                + "==================================================================\n";
        Report a = ReportParser.parse("wildfly_precheck_was07_20261016_090000_pid100.txt", head
                + "[정보] 실행 중인 WildFly 프로세스 자동 탐지: PID 100\n[정보] 서버 IP: 10.1.2.3 10.9.9.9\n[정보] 설치 폴더: /opt/wildfly\n");
        Report b = ReportParser.parse("wildfly_precheck_was07_20261017_090000_pid999.txt", head
                + "[정보] 실행 중인 WildFly 프로세스 자동 탐지: PID 999\n[정보] 설치 폴더: /opt/wildfly\n");
        Report c = ReportParser.parse("wildfly_precheck_was07_20261016_090000_pid200.txt", head
                + "[정보] 인스턴스 구분: base=/srv/app2 config=standalone-full.xml\n[정보] 설치 폴더: /opt/wildfly\n");
        assertEquals("100", a.pid);
        assertEquals(a.instanceKey(), b.instanceKey());
        assertFalse(a.instanceKey().equals(c.instanceKey()));
        assertEquals("base=/srv/app2 config=standalone-full.xml", c.confArg);
        assertEquals(java.util.List.of("10.1.2.3", "10.9.9.9"), a.ips);
        assertEquals("10.1.2.3", a.displayIp());
        assertNull(b.displayIp());
        b.fallbackIp = "172.16.0.5";
        assertEquals("172.16.0.5", b.displayIp());
    }

    @Test
    void stoppedInstanceHomeTaggedFilenameParses() {
        // 꺼져 있는/대기 WildFly 를 -E(=-H) 로 점검하면 파일명이 ..._home<태그>_<폴더이름>.txt 꼴이다.
        // (1) 에이전트가 보낸 리포트의 source(에이전트 이름)와 (2) pid=null 이 정상 인식돼야 하고,
        // (3) 같은 호스트의 서로 다른 설치 폴더는 다른 instanceKey 를 가져 서로 덮어쓰지 않아야 한다.
        String head = "WildFly 패치 전 보안 사전 점검  |  호스트: was07  |  일시: 2026-10-16 09:00:00\n"
                + "==================================================================\n"
                + " [1] 버전 및 설치 방식 확인\n"
                + "==================================================================\n";
        Report s1 = ReportParser.parse(
                "agent-web_01__wildfly_precheck_was07_20261016_090001_home1_wildfly_standby1.txt",
                head + "[정보] 설치 폴더: /opt/wildfly-standby1\n");
        Report s2 = ReportParser.parse(
                "agent-web_01__wildfly_precheck_was07_20261016_090002_home2_wildfly_standby2.txt",
                head + "[정보] 설치 폴더: /opt/wildfly-standby2\n");
        assertEquals("web_01", s1.source);          // 수동 업로드(null)로 오인되면 안 됨
        assertEquals(Product.WILDFLY, s1.product);
        assertNull(s1.pid);                           // 꺼진 인스턴스는 PID 가 없음
        assertEquals("was07", s1.host);
        assertEquals("2026-10-16 09:00:00", s1.checkedAt);
        assertFalse(s1.instanceKey().equals(s2.instanceKey()), "설치 폴더가 다르면 인스턴스 키도 달라야 함");
    }

    @Test
    void jboss6ReportParsesAsOwnProduct() {
        // 구형 JBoss AS 6 리포트: (1) 머리글로 JBOSS6 제품 인식, (2) 파일명(에이전트 접두어·_home 태그) 파싱,
        // (3) 섹션[4]의 [위험]이 침해 의심(compromise)로 집계되는지, (4) EOL 플래그.
        String text = "JBoss AS 6 패치 전 보안 사전 점검  |  호스트: legacy01  |  일시: 2026-12-10 09:00:00\n"
                + "==================================================================\n"
                + " [1] 버전 / 설치 / 실행 상태\n"
                + "==================================================================\n"
                + "[정보] 설치 폴더: /opt/jboss-6.0.0.M1\n"
                + "[정보] 프로파일: default\n"
                + "[위험] 지원 종료(EOL) 제품입니다. JBoss AS 6(및 상용 EAP 6 계열)은 보안 패치가 제공되지 않습니다.\n"
                + " [4] 침해 흔적 점검 (이미 해킹당했는지)\n"
                + "[위험] HTTP Invoker 배포됨(JMXInvokerServlet/EJBInvokerServlet 등) → 역직렬화 RCE 표면\n"
                + " 점검 요약\n"
                + "  [위험] 2건   [주의] 0건   [양호] 3건   [정보] 2건\n";
        Report r = ReportParser.parse(
                "agent-was_legacy__jboss6_precheck_legacy01_20261210_090000_home_opt_jboss_6_0_0_M1.txt", text);
        assertEquals(Product.JBOSS6, r.product);
        assertEquals("was_legacy", r.source);
        assertNull(r.pid);
        assertEquals("legacy01", r.host);
        assertEquals("/opt/jboss-6.0.0.M1", r.binary);
        assertEquals("default", r.confArg);
        assertTrue(r.eol);
        assertEquals(2, r.risk);
        assertTrue(r.compromiseSuspected(), "섹션[4]의 [위험]은 침해 의심으로 집계돼야 함");
    }

    @Test
    void jboss6InstanceTaggedFilenamesParse() {
        // 비표준 domains/ 레이아웃에서 인스턴스별 리포트는 파일명 끝에 인스턴스 태그가 붙는다.
        // 꺼진 인스턴스(_home<설치태그>_<인스턴스태그>)와 실행 인스턴스(_pid<PID>_<인스턴스태그>) 모두 파싱돼야 한다.
        String head = "JBoss AS 6 패치 전 보안 사전 점검  |  호스트: was07  |  일시: 2026-12-11 09:00:00\n"
                + " [1] 버전 / 설치 / 실행 상태\n[정보] 설치 폴더: /opt/jboss-6.0.0.M1\n";
        Report stopped = ReportParser.parse(
                "agent-web01__jboss6_precheck_was07_20261211_090000_home_jboss_6_0_0_M1_srnd_proj10.txt",
                head + "[정보] 프로파일: srnd_proj10\n");
        assertEquals(Product.JBOSS6, stopped.product);
        assertEquals("web01", stopped.source);
        assertEquals("was07", stopped.host);
        assertNull(stopped.pid);
        Report running = ReportParser.parse(
                "jboss6_precheck_was07_20261211_090000_pid1234_srnd_proj11.txt",
                head + "[정보] 프로파일: srnd_proj11\n");
        assertEquals(Product.JBOSS6, running.product);
        assertEquals("1234", running.pid);
        // 같은 호스트의 서로 다른 인스턴스는 서로 다른 instanceKey 를 가져 덮어쓰지 않아야 한다.
        assertFalse(stopped.instanceKey().equals(running.instanceKey()));
    }

    @Test
    void missingSummaryIsDataQualityWarning() {
        String text = "WildFly 패치 전 보안 사전 점검  |  호스트: h  |  일시: 2026-10-16 09:00:00\n"
                + " [1] 버전 및 설치 방식 확인\n"
                + "[위험] WildFly 설치 폴더를 찾지 못했습니다. WildFly 를 기동한 상태에서 다시 실행하거나 -H 로 경로를 지정하세요.\n";
        Report r = ReportParser.parse("wildfly_precheck_h_20261016_090000.txt", text);
        assertFalse(r.summaryFound);
        assertEquals(1, r.risk);
        assertEquals(2, r.dataQuality.size(), r.dataQuality.toString());
    }

    /** server.log 를 못 찾은 것은 침해 흔적이 아니라 점검 누락 → "확인 필요"가 아니라 데이터 경고 */
    @Test
    void missingServerLogIsCoverageGap() {
        String text = "WildFly 패치 전 보안 사전 점검  |  호스트: h  |  일시: 2026-10-16 09:00:00\n"
                + " [4] 침해 흔적 점검 (이미 해킹당했는지)\n"
                + "[주의] server.log 를 찾지 못했습니다. WildFly 로그 기반 공격 흔적 점검을 건너뜁니다. (찾아본 곳: /opt/w/standalone/log 아래 3단계, 로깅 설정의 파일 경로)\n"
                + "[양호] 배포된 앱에 웹쉘 의심 코드 패턴 JSP 없음 (패턴 우회형·컴파일된 클래스형 웹쉘은 탐지 못함)\n";
        Report r = ReportParser.parse("wildfly_precheck_h_20261016_090000.txt", text);
        assertEquals("clean", r.intrusionStatus());
        assertTrue(r.dataQuality.stream().anyMatch(d -> d.contains("server.log 를 찾지 못해")), r.dataQuality.toString());
    }

    @Test
    void decodesEucKr() {
        String s = "WildFly 패치 전 보안 사전 점검  |  호스트: h  |  일시: 2026-01-01 00:00:00";
        assertEquals(s, ReportParser.decode(s.getBytes(Charset.forName("MS949"))));
    }

    /** 스크립트의 vcmp 와 같은 규칙 (스크립트 쪽도 같은 사례로 확인함) */
    @Test
    void comparesMavenStyleVersions() {
        assertTrue(ReportParser.compareVersions("2.2.19.Final", "2.2.24.Final") < 0);
        assertTrue(ReportParser.compareVersions("2.4.3.Final", "2.2.39.Final") > 0);
        assertTrue(ReportParser.compareVersions("2.3.0.Alpha1", "2.3.0.Final") < 0);
        assertEquals(0, ReportParser.compareVersions("2.3.0.Final", "2.3.0"));
        assertEquals(0, ReportParser.compareVersions("2.0.19.FINAL", "2.0.19.Final"));
        assertEquals(0, ReportParser.compareVersions("17.0", "17.0.0.Final"));
        assertTrue(ReportParser.compareVersions("41.0.0.Beta1", "41.0.0.Final") < 0);
        assertEquals(0, ReportParser.compareVersions("7.2.5.GA", "7.2.5.Final"));
        assertTrue(ReportParser.compareVersions("2.2.5.SP1", "2.2.5.Final") > 0);
        assertTrue(ReportParser.compareVersions("2.3.0.CR1", "2.3.0.Beta2") > 0);
        assertTrue(ReportParser.compareVersions("4.7.8.Final", "4.7.10.Final") < 0);
        assertTrue(ReportParser.compareVersions("40.0.1.Final", "41.0.1.Final") < 0);
    }

    @Test
    void jsonEscapesHtml() {
        assertEquals("\"\\u003cscript\\u003e\\\"\"", Json.write("<script>\""));
    }
}
