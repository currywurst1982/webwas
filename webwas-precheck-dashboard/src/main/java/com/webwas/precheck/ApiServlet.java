package com.webwas.precheck;

import jakarta.servlet.ServletException;
import jakarta.servlet.annotation.MultipartConfig;
import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.Part;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.logging.Logger;

/**
 * 대시보드 화면이 사용하는 JSON API. (로그인·CSRF 검사는 AuthFilter 에서 끝난 상태)
 *  GET    /api/me                    현재 사용자
 *  GET    /api/reports               인스턴스별 최신 리포트 요약 (화면 기본. ETag·gzip)
 *  GET    /api/reports?scope=all     전체 리포트 요약 (서버 목록에서 "인스턴스별 최신만" 을 끌 때)
 *  GET    /api/reports?instance=키   한 인스턴스의 점검 이력
 *  GET    /api/daily?days=14         일자·제품·에이전트별 점검 건수 / 침해 의심 건수 (추이 차트용)
 *  GET    /api/reports/{파일명}       리포트 상세
 *  GET    /api/reports/{파일명}/raw   원본 텍스트
 *  POST   /api/reports               리포트 업로드 (관리자, multipart "files")
 *  DELETE /api/reports/{파일명}       리포트 삭제 (관리자, 휴지통으로 이동)
 *  POST   /api/agent-url             (관리자) 에이전트 설치 명령에 쓸 대시보드 주소: url= (비우면 브라우저 주소 사용)
 *  POST   /api/scan-settings         (관리자) 모든 에이전트에 적용할 점검 설정: recentDays= runTimeout= (비우면 지정 안 함)
 *  GET    /api/exceptions            예외(위험 수용) 목록
 *  POST   /api/exceptions            (관리자) 예외 등록: report, section, text, scope=instance|product, reason, days=30|90|180|365
 *  DELETE /api/exceptions/{id}       (관리자) 예외 해제
 *  POST   /api/reset                 점검 기록 초기화 (관리자) scope=instance|agent|product|old|all, value, dryRun=true(미리보기),
 *                                    confirm=초기화(실행 시 필수), agentState=true(scope=agent 일 때 에이전트 상태도 초기화)
 *  GET    /api/users                 사용자 목록 (관리자)
 *  POST   /api/users                 사용자 추가 (관리자) → 임시 비밀번호 반환
 *  POST   /api/users/{아이디}/reset   비밀번호 초기화 (관리자) → 임시 비밀번호 반환
 *  DELETE /api/users/{아이디}         사용자 삭제 (관리자)
 *  GET    /api/agents                에이전트 목록·상태
 *  POST   /api/agents                에이전트 등록 (관리자) → 토큰 반환(한 번만)
 *  POST   /api/agents-run            전체 에이전트 "지금 점검" 요청 (관리자)
 *  POST   /api/agents/{이름}/run      "지금 점검" 요청 (관리자)
 *  POST   /api/agents/{이름}/token    토큰 재발급 (관리자)
 *  POST   /api/agents/{이름}/interval 점검 주기 변경 (관리자, hours)
 *  DELETE /api/agents/{이름}          에이전트 삭제 (관리자)
 *  GET    /api/reports/{파일명}/intrusion.pdf  [4] 침해 흔적만 발췌한 PDF
 *  GET    /api/suspects.pdf          침해 의심 서버 전체 PDF (인스턴스별 최신 점검)
 *  GET    /api/config.pdf[?source=에이전트][&product=제품]  설정 취약 항목별 대상 서버 PDF (인스턴스별 최신 점검)
 *  GET    /api/cve.pdf[?source=에이전트][&product=제품]     CVE별 대상 서버 PDF (인스턴스별 최신 점검)
 *  GET    /api/latest-version        제품별(Apache/WildFly/Tomcat) 최신 버전 정보
 *  POST   /api/latest-version        (관리자) action=refresh | auto(product) | manual(product, version) | skip(value=true/false)
 *  GET    /api/cve-feed              CVE 목록 자동 업데이트 상태
 *  POST   /api/cve-feed              (관리자) action=refresh → 지금 다시 받기 (백그라운드)
 */
@WebServlet("/api/*")
@MultipartConfig(maxFileSize = ReportStore.MAX_FILE_BYTES, maxRequestSize = 60L * 1024 * 1024, fileSizeThreshold = 1024 * 1024)
public class ApiServlet extends HttpServlet {
    private static final Logger LOG = Logger.getLogger(ApiServlet.class.getName());

    private String[] parts(HttpServletRequest req) {
        String p = req.getPathInfo();
        if (p == null || p.equals("/")) return new String[0];
        return p.substring(1).split("/");
    }

    @Override
    protected void doGet(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String[] p = parts(req);
        ReportStore store = Web.reports(getServletContext());
        if (p.length == 1 && p[0].equals("me")) {
            Web.json(resp, 200, Map.of("user", Web.user(req), "admin", Web.isAdmin(req),
                    "csrf", Web.csrf(req.getSession()), "reportDir", Web.isAdmin(req) ? store.dir().toString() : "",
                    "httpsOnly", AppInit.httpsOnly(),
                    "secure", req.isSecure() || "https".equalsIgnoreCase(req.getHeader("X-Forwarded-Proto"))));
        } else if (p.length == 1 && p[0].equals("audit")) {
            if (!requireAdmin(req, resp)) return;
            int n = 200;
            try { n = Math.max(1, Math.min(2000, Integer.parseInt(req.getParameter("n")))); } catch (RuntimeException ignore) { /* 기본 200 */ }
            Web.json(resp, 200, Map.of("entries", Web.audit(getServletContext()).recent(n)));
        } else if (p.length == 1 && p[0].equals("reports")) {
            LatestVersions latest = Web.latest(getServletContext());
            List<Report> all = allReports(store);
            String scope = "all".equals(req.getParameter("scope")) ? "all" : "latest";
            String instance = req.getParameter("instance");
            List<Report> out;
            if (instance != null) {
                out = all.stream().filter(r -> r.instanceKey().equals(instance)).toList();
                scope = "instance:" + instance;
            } else if (scope.equals("all")) {
                out = all;
            } else {
                out = ConfigIssues.latestPerInstance(all);
            }
            resp.setHeader("X-Total-Reports", String.valueOf(all.size()));
            Web.json(req, resp, out.stream().map(r -> r.toSummary(latest)).toList(), etag(store, scope));
        } else if (p.length == 1 && p[0].equals("daily")) {
            int days = 14;
            try {
                days = Math.max(1, Math.min(90, Integer.parseInt(req.getParameter("days"))));
            } catch (RuntimeException ignored) {
                // 기본 14일
            }
            Web.json(req, resp, daily(allReports(store), days), etag(store, "daily" + days));
        } else if ((p.length == 2 || p.length == 3) && p[0].equals("reports")) {
            // 전체 보강(allReports)은 리포트가 많을수록 느리다(80대·수천 건이면 매 상세 열 때 전부 IP·그룹·예외 재계산).
            // 상세·지난 점검 비교에는 보강이 필요 없으므로(diff 는 instanceKey·일시·findings 만 사용) 보강 없는 캐시 목록을 쓰고, 대상 1건만 보강한다.
            List<Report> all = store.all();
            Report light = p[1] == null ? null : all.stream().filter(x -> x.id.equals(p[1])).findFirst().orElse(null);
            Report r = light == null ? null : store.full(light.id);
            if (r != null) enrichOne(r);   // fallbackIp·group·예외(위험 수용) 반영
            if (r == null) {
                Web.json(resp, 404, Map.of("error", "리포트를 찾을 수 없습니다."));
            } else if (p.length == 3 && p[2].equals("raw")) {
                resp.setContentType("text/plain;charset=UTF-8");
                resp.setHeader("Content-Disposition", "attachment; filename=\"" + r.id + "\"");
                resp.setHeader("Cache-Control", "no-store");
                resp.getWriter().write(r.raw);
            } else if (p.length == 3 && p[2].equals("intrusion.pdf")) {
                LOG.info("[webwas-precheck] 침해 흔적 PDF: " + r.id + " by " + Web.user(req));
                try {
                    sendPdf(resp, IntrusionPdf.single(r, Web.latest(getServletContext()), Web.user(req)),
                            "intrusion_" + ascii(r.host) + "_" + ascii(r.checkedAt) + ".pdf");
                } catch (RuntimeException | Error e) {
                    LOG.log(java.util.logging.Level.SEVERE, "[webwas-precheck] 침해 흔적 PDF 생성 실패: " + r.id, e);
                    if (!resp.isCommitted()) {
                        resp.reset();
                        Web.json(resp, 500, Map.of("error", "PDF 생성 중 서버 오류", "report", r.id, "detail", pdfErrorDetail(e)));
                    }
                }
            } else if (p.length == 2) {
                Map<String, Object> d = r.toDetail(Web.latest(getServletContext()));
                // 같은 서버의 바로 전 점검과 비교 (새로 생긴/해결된 항목, 미조치 CVE 변화) — 위에서 구한 all 재사용
                d.put("diff", ReportDiff.diff(r, ReportDiff.previous(all, r)));
                Web.json(req, resp, d, null);
            } else {
                Web.json(resp, 404, Map.of("error", "없는 주소입니다."));
            }
        } else if (p.length == 1 && p[0].equals("suspects.pdf")) {
            List<Report> suspects = new ArrayList<>();
            for (Report light : suspects(allReports(store))) { // PDF 에는 [4] 원문이 필요하므로 파일에서 다시 읽음
                Report full = store.full(light.id);
                if (full == null) continue;
                full.fallbackIp = light.fallbackIp;
                suspects.add(full);
            }
            if (suspects.isEmpty()) {
                Web.json(resp, 404, Map.of("error", "침해 의심 서버가 없습니다."));
                return;
            }
            LOG.info("[webwas-precheck] 침해 의심 서버 전체 PDF (" + suspects.size() + "대) by " + Web.user(req));
            sendPdf(resp, IntrusionPdf.combined(suspects, Web.latest(getServletContext()), Web.user(req)),
                    "intrusion_suspects_" + java.time.LocalDate.now() + ".pdf");
        } else if (p.length == 1 && (p[0].equals("config.pdf") || p[0].equals("cve.pdf"))) {
            String source = req.getParameter("source");
            if (source != null && !source.isBlank() && !AgentStore.validName(source)) {
                Web.json(resp, 400, Map.of("error", "잘못된 에이전트 이름"));
                return;
            }
            boolean bySource = source != null && !source.isBlank();
            Product product = Product.byId(req.getParameter("product"));
            List<Report> latestReports = ConfigIssues.latestPerInstance(allReports(store)).stream()
                    .filter(r -> !bySource || source.equals(r.source))
                    .filter(r -> product == null || r.product == product).toList();
            String scope = (product == null ? "전체 제품" : product.label + "만") + " · " + (bySource ? "에이전트 " + source + " 수집분만" : "전체 서버");
            String suffix = (product == null ? "" : product.id + "_") + (bySource ? ascii(source) + "_" : "") + java.time.LocalDate.now() + ".pdf";
            LatestVersions lvs = Web.latest(getServletContext());
            String latest = product == null ? lvs.summary() : product.label + " " + lvs.get(product).display();
            if (p[0].equals("cve.pdf")) {
                List<CveIssues.Item> cves = CveIssues.group(latestReports);
                LOG.info("[webwas-precheck] CVE PDF (" + cves.size() + "건, " + scope + ") by " + Web.user(req));
                sendPdf(resp, CvePdf.build(cves, latestReports.size(), latest, scope, Web.user(req)), "cve_targets_" + suffix);
                return;
            }
            List<ConfigIssues.Item> items = ConfigIssues.group(latestReports);
            LOG.info("[webwas-precheck] 설정 취약 PDF (" + items.size() + "종, " + scope + ") by " + Web.user(req));
            sendPdf(resp, ConfigPdf.build(items, latestReports.size(), latest, scope, Web.user(req)), "config_issues_" + suffix);
        } else if (p.length == 1 && p[0].equals("latest-version")) {
            Web.json(resp, 200, Web.latest(getServletContext()).toMap());
        } else if (p.length == 1 && p[0].equals("cve-feed")) {
            Web.json(resp, 200, Web.cve(getServletContext()).toMap());
        } else if (p.length == 1 && p[0].equals("agents")) {
            long now = System.currentTimeMillis();
            Object sha = getServletContext().getAttribute(AppInit.ATTR_SCRIPT_SHA);
            String expected = sha == null ? null : sha.toString();
            Map<String, Object> out = new LinkedHashMap<>();
            out.put("now", now);
            out.put("expectedScriptSha256", expected);
            Object av = getServletContext().getAttribute(AppInit.ATTR_AGENT_VERSION);
            String expectedAgent = av == null ? null : av.toString();
            out.put("expectedAgentVersion", expectedAgent);
            SiteSettings st = Web.settings(getServletContext());
            out.put("agentUrl", st.agentUrl());
            out.put("scanRecentDays", st.recentDays());
            out.put("scanRunTimeout", st.runTimeout());
            out.put("scanMaxLogScanMb", st.maxLogScanMb());
            LatestVersions lv = Web.latest(getServletContext());
            List<Report> latestReports = ConfigIssues.latestPerInstance(allReports(Web.reports(getServletContext())));
            IpGroupRules ipg = Web.ipGroups(getServletContext());
            out.put("ipGroups", ipg == null ? List.of() : ipg.list().stream().map(IpGroupRules.Rule::toMap).toList());
            out.put("agents", Web.agents(getServletContext()).list().stream().map(a -> {
                Map<String, Object> m = a.toMap(now, expected);
                // 실제 적용되는 그룹: 수동 라벨 우선, 없으면 IP 규칙(접속 IP 기준)
                String eff = a.group != null && !a.group.isEmpty() ? a.group : (ipg == null ? null : ipg.match(a.ip));
                m.put("effectiveGroup", eff);
                m.put("groupFromRule", (a.group == null || a.group.isEmpty()) && eff != null);
                // 마지막 점검의 제품·인스턴스 전체 (같은 제품이 여러 개여도, 버전을 못 읽었어도 모두)
                List<Map<String, Object>> insts = new ArrayList<>();
                for (Report r : AgentStore.lastRunInstances(latestReports, a.name)) {
                    Map<String, Object> im = new LinkedHashMap<>();
                    im.put("product", r.product.id);
                    im.put("version", r.version);
                    im.put("upToDate", r.version != null && lv.isUpToDate(r.product, r.version));
                    im.put("binary", r.binary);
                    im.put("confArg", r.confArg);
                    im.put("reportId", r.id);
                    insts.add(im);
                }
                m.put("instances", insts);
                // 에이전트 본체가 WAR 의 에이전트보다 낮으면 재설치 필요 (점검 스크립트 비교와 별개)
                m.put("agentOutdated", expectedAgent != null && a.agentVersion != null
                        && ReportParser.compareVersions(a.agentVersion, expectedAgent) < 0);
                // 원격 스크립트 업데이트(버튼) 지원 여부: 에이전트 2.4.0 이상
                m.put("updateCapable", a.agentVersion != null && ReportParser.compareVersions(a.agentVersion, "2.4.0") >= 0);
                // 점검 중단(버튼) 지원 여부: 에이전트 2.7.0 이상
                m.put("abortCapable", a.agentVersion != null && ReportParser.compareVersions(a.agentVersion, "2.7.0") >= 0);
                Map<String, Boolean> each = new LinkedHashMap<>();
                a.versions.forEach((prod, v) -> each.put(prod.id, lv.isUpToDate(prod, v)));
                m.put("versionUpToDate", each);
                m.put("upToDate", AgentStore.upToDate(a, lv));
                m.put("autoSkipped", lv.skipUpToDate() && AgentStore.upToDate(a, lv));
                return m;
            }).toList());
            Web.json(resp, 200, out);
        } else if (p.length == 1 && p[0].equals("exceptions")) {
            long now = System.currentTimeMillis();
            Web.json(resp, 200, Map.of("now", now, "items",
                    Web.exceptions(getServletContext()).list().stream().map(e -> e.toMap(now)).toList()));
        } else if (p.length == 1 && p[0].equals("ip-groups")) {
            Web.json(resp, 200, Map.of("rules",
                    Web.ipGroups(getServletContext()).list().stream().map(IpGroupRules.Rule::toMap).toList()));
        } else if (p.length == 1 && p[0].equals("users")) {
            if (!requireAdmin(req, resp)) return;
            List<Map<String, Object>> out = new ArrayList<>();
            for (UserStore.User u : Web.users(getServletContext()).list()) {
                out.add(Map.of("name", u.name(), "role", u.role(), "mustChange", u.mustChange()));
            }
            Web.json(resp, 200, out);
        } else {
            Web.json(resp, 404, Map.of("error", "없는 주소입니다."));
        }
    }

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException, ServletException {
        String[] p = parts(req);
        if (!requireAdmin(req, resp)) return;
        try {
            postDispatch(req, resp, p);
        } finally {
            // 성공한(4xx/5xx 아님) 관리자 변경 작업만 감사 로그에 남김 (비밀번호·토큰 값은 제외)
            if (resp.getStatus() < 400) Web.audit(req, auditAction(req, p));
        }
    }

    /** 관리자 작업 설명 문자열 (감사 로그용). 민감한 파라미터는 뺀다. */
    private static String auditAction(HttpServletRequest req, String[] p) {
        StringBuilder sb = new StringBuilder(req.getMethod()).append(" ").append(String.join("/", p));
        StringBuilder params = new StringBuilder();
        try {
            var names = req.getParameterNames();
            while (names.hasMoreElements()) {
                String k = names.nextElement();
                String lk = k.toLowerCase();
                if (lk.equals("_csrf") || lk.contains("pass") || lk.contains("token") || lk.contains("secret")) continue;
                String v = req.getParameter(k);
                if (v == null || v.isEmpty()) continue;
                if (v.length() > 80) v = v.substring(0, 80) + "…";
                if (params.length() > 0) params.append(" ");
                params.append(k).append("=").append(v);
            }
        } catch (RuntimeException ignore) {
            // multipart 등 파라미터를 못 읽는 경우는 경로만 기록
        }
        if (params.length() > 0) sb.append(" (").append(params).append(")");
        return sb.toString();
    }

    private void postDispatch(HttpServletRequest req, HttpServletResponse resp, String[] p) throws IOException, ServletException {
        if (p.length >= 1 && (p[0].equals("agents") || p[0].equals("agents-run") || p[0].equals("agents-update"))) {
            agentAction(req, resp, p);
        } else if (p.length == 1 && p[0].equals("latest-version")) {
            LatestVersions lvs = Web.latest(getServletContext());
            String action = req.getParameter("action");
            Product product = Product.byId(req.getParameter("product"));
            try {
                switch (action == null ? "" : action) {
                    case "refresh" -> {
                        if (product == null) lvs.refreshAll();
                        else lvs.get(product).refresh();
                    }
                    case "auto" -> requireProduct(product, lvs).setAuto();
                    case "manual" -> requireProduct(product, lvs).setManual(req.getParameter("version") == null ? null : req.getParameter("version").trim());
                    case "skip" -> lvs.setSkipUpToDate("true".equals(req.getParameter("value")));
                    default -> throw new IllegalArgumentException("알 수 없는 작업입니다.");
                }
            } catch (IllegalArgumentException e) {
                Web.json(resp, 400, Map.of("error", e.getMessage()));
                return;
            }
            LOG.info("[webwas-precheck] 최신 버전 설정 변경(" + action + (product == null ? "" : ", " + product.label) + ") by "
                    + Web.user(req) + " → " + lvs.summary());
            Web.json(resp, 200, lvs.toMap());
        } else if (p.length == 1 && p[0].equals("cve-feed")) {
            if (!"refresh".equals(req.getParameter("action"))) {
                Web.json(resp, 400, Map.of("error", "알 수 없는 작업입니다."));
                return;
            }
            CveFeed cve = Web.cve(getServletContext());
            LOG.info("[webwas-precheck] CVE 목록 즉시 갱신 요청 by " + Web.user(req));
            Thread t = new Thread(cve::refreshAll, "webwas-precheck-cve-refresh");
            t.setDaemon(true);
            t.start();
            Web.json(resp, 202, Map.of("started", true));
        } else if (p.length == 1 && p[0].equals("reports")) {
            upload(req, resp);
        } else if (p.length == 1 && p[0].equals("reset")) {
            reset(req, resp);
        } else if (p.length == 1 && p[0].equals("agent-url")) {
            try {
                String u = Web.settings(getServletContext()).setAgentUrl(req.getParameter("url"));
                LOG.info("[webwas-precheck] 에이전트 접속 주소: " + (u.isEmpty() ? "(브라우저 주소 사용)" : u) + " by " + Web.user(req));
                Web.json(resp, 200, Map.of("agentUrl", u));
            } catch (IllegalArgumentException e) {
                Web.json(resp, 400, Map.of("error", e.getMessage()));
            }
        } else if (p.length == 1 && p[0].equals("scan-settings")) {
            try {
                SiteSettings st = Web.settings(getServletContext());
                int rd = parseIntParam(req.getParameter("recentDays"));
                int rt = parseIntParam(req.getParameter("runTimeout"));
                int ms = parseIntParam(req.getParameter("maxLogScanMb"));
                st.setRecentDays(rd);
                st.setRunTimeout(rt);
                st.setMaxLogScanMb(ms);
                LOG.info("[webwas-precheck] 점검 설정 변경: recentDays=" + (rd == 0 ? "(지정 안 함)" : rd)
                        + " runTimeout=" + (rt == 0 ? "(지정 안 함)" : rt)
                        + " maxLogScanMb=" + (ms == 0 ? "(무제한)" : ms) + " by " + Web.user(req));
                Web.json(resp, 200, Map.of("scanRecentDays", st.recentDays(), "scanRunTimeout", st.runTimeout(),
                        "scanMaxLogScanMb", st.maxLogScanMb()));
            } catch (IllegalArgumentException e) {
                Web.json(resp, 400, Map.of("error", e.getMessage()));
            }
        } else if (p.length == 1 && p[0].equals("exceptions")) {
            addException(req, resp);
        } else if (p.length == 1 && p[0].equals("ip-groups")) {
            try {
                IpGroupRules.Rule r = Web.ipGroups(getServletContext()).add(req.getParameter("pattern"), req.getParameter("group"));
                LOG.info("[webwas-precheck] IP 자동 그룹 규칙 추가: " + r.pattern + " → " + r.group + " by " + Web.user(req));
                Web.json(resp, 200, r.toMap());
            } catch (IllegalArgumentException e) {
                Web.json(resp, 400, Map.of("error", e.getMessage()));
            }
        } else if (p.length == 1 && p[0].equals("users")) {
            String name = trim(req.getParameter("name"));
            String role = req.getParameter("role");
            UserStore users = Web.users(getServletContext());
            if (!UserStore.validUsername(name)) {
                Web.json(resp, 400, Map.of("error", "아이디는 영문/숫자/._- 3~32자여야 합니다."));
                return;
            }
            if (users.find(name) != null) {
                Web.json(resp, 409, Map.of("error", "이미 있는 아이디입니다."));
                return;
            }
            String temp = UserStore.randomPassword();
            users.put(name, temp, UserStore.ROLE_ADMIN.equals(role) ? UserStore.ROLE_ADMIN : UserStore.ROLE_VIEWER, true);
            LOG.info("[webwas-precheck] 사용자 추가: " + name + " by " + Web.user(req));
            Web.json(resp, 200, Map.of("name", name, "tempPassword", temp));
        } else if (p.length == 3 && p[0].equals("users") && p[2].equals("reset")) {
            UserStore users = Web.users(getServletContext());
            UserStore.User u = users.find(p[1]);
            if (u == null) {
                Web.json(resp, 404, Map.of("error", "사용자가 없습니다."));
                return;
            }
            String temp = UserStore.randomPassword();
            users.put(u.name(), temp, u.role(), true);
            LOG.info("[webwas-precheck] 비밀번호 초기화: " + u.name() + " by " + Web.user(req));
            Web.json(resp, 200, Map.of("name", u.name(), "tempPassword", temp));
        } else {
            Web.json(resp, 404, Map.of("error", "없는 주소입니다."));
        }
    }

    @Override
    protected void doDelete(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String[] p = parts(req);
        if (!requireAdmin(req, resp)) return;
        if (p.length == 2 && p[0].equals("reports")) {
            boolean ok = Web.reports(getServletContext()).delete(p[1]);
            if (ok) LOG.info("[webwas-precheck] 리포트 삭제: " + p[1] + " by " + Web.user(req));
            Web.json(resp, ok ? 200 : 404, Map.of("deleted", ok));
        } else if (p.length == 2 && p[0].equals("exceptions")) {
            boolean ok = Web.exceptions(getServletContext()).remove(p[1]);
            if (ok) LOG.warning("[webwas-precheck] 예외(위험 수용) 해제: " + p[1] + " by " + Web.user(req));
            Web.json(resp, ok ? 200 : 404, Map.of("deleted", ok));
        } else if (p.length == 2 && p[0].equals("agents")) {
            boolean ok = Web.agents(getServletContext()).remove(p[1]);
            if (ok) LOG.info("[webwas-precheck] 에이전트 삭제: " + p[1] + " by " + Web.user(req));
            Web.json(resp, ok ? 200 : 404, Map.of("deleted", ok));
        } else if (p.length == 2 && p[0].equals("ip-groups")) {
            int idx;
            try { idx = Integer.parseInt(p[1]); } catch (NumberFormatException e) { idx = -1; }
            boolean ok = idx >= 0 && Web.ipGroups(getServletContext()).remove(idx);
            if (ok) LOG.info("[webwas-precheck] IP 자동 그룹 규칙 삭제 #" + idx + " by " + Web.user(req));
            Web.json(resp, ok ? 200 : 404, Map.of("deleted", ok));
        } else if (p.length == 2 && p[0].equals("users")) {
            UserStore users = Web.users(getServletContext());
            UserStore.User u = users.find(p[1]);
            if (u == null) {
                Web.json(resp, 404, Map.of("error", "사용자가 없습니다."));
            } else if (u.name().equals(Web.user(req))) {
                Web.json(resp, 400, Map.of("error", "자기 자신은 삭제할 수 없습니다."));
            } else if (UserStore.ROLE_ADMIN.equals(u.role()) && users.adminCount() <= 1) {
                Web.json(resp, 400, Map.of("error", "마지막 관리자는 삭제할 수 없습니다."));
            } else {
                users.remove(u.name());
                LOG.info("[webwas-precheck] 사용자 삭제: " + u.name() + " by " + Web.user(req));
                Web.json(resp, 200, Map.of("deleted", true));
            }
        } else {
            Web.json(resp, 404, Map.of("error", "없는 주소입니다."));
        }
    }

    private void agentAction(HttpServletRequest req, HttpServletResponse resp, String[] p) throws IOException {
        AgentStore agents = Web.agents(getServletContext());
        String by = Web.user(req);
        try {
            if (p.length == 1 && p[0].equals("agents-run")) {
                int n = agents.requestRun(null);
                long nowMs = System.currentTimeMillis();
                long offline = agents.list().stream().filter(a -> "offline".equals(a.state(nowMs)) || "never".equals(a.state(nowMs))).count();
                LOG.info("[webwas-precheck] 전체 에이전트 점검 요청 (" + n + "대) by " + by);
                Web.json(resp, 200, Map.of("requested", n, "offline", offline));
            } else if (p.length == 1 && p[0].equals("agents-update")) {
                // 스크립트/에이전트가 대시보드와 다른 에이전트만 업데이트 요청 (2.4.0 미만은 원격 업데이트 미지원이라 제외)
                Object sha = getServletContext().getAttribute(AppInit.ATTR_SCRIPT_SHA);
                String expSha = sha == null ? null : sha.toString();
                Object av = getServletContext().getAttribute(AppInit.ATTR_AGENT_VERSION);
                String expAgent = av == null ? null : av.toString();
                List<String> names = new ArrayList<>();
                int notCapable = 0;
                for (AgentStore.Agent a : agents.list()) {
                    boolean capable = a.agentVersion != null && ReportParser.compareVersions(a.agentVersion, "2.4.0") >= 0;
                    boolean scriptDiff = a.scriptSha256 != null && expSha != null && !expSha.equals(a.scriptSha256);
                    boolean agentOld = expAgent != null && a.agentVersion != null && ReportParser.compareVersions(a.agentVersion, expAgent) < 0;
                    if (scriptDiff || agentOld) {
                        if (capable) names.add(a.name); else notCapable++;
                    }
                }
                int n = agents.requestUpdate(names);
                LOG.info("[webwas-precheck] 전체 스크립트 업데이트 요청 (" + n + "대) by " + by);
                Web.json(resp, 200, Map.of("requested", n, "notCapable", notCapable));
            } else if (p.length == 3 && p[2].equals("update-scripts")) {
                boolean capable = agents.list().stream().anyMatch(a -> a.name.equals(p[1])
                        && a.agentVersion != null && ReportParser.compareVersions(a.agentVersion, "2.4.0") >= 0);
                if (!capable) {
                    Web.json(resp, 400, Map.of("error", "이 에이전트는 원격 업데이트를 지원하지 않는 버전입니다(2.4.0 미만). 한 번은 수동 재설치가 필요합니다."));
                } else {
                    agents.requestUpdate(p[1]);
                    LOG.info("[webwas-precheck] 에이전트 스크립트 업데이트 요청: " + p[1] + " by " + by);
                    Web.json(resp, 200, Map.of("requested", 1));
                }
            } else if (p.length == 1) {
                String name = req.getParameter("name");
                name = name == null ? null : name.trim();
                String token = agents.create(name, parseHours(req.getParameter("intervalHours")), req.getParameter("group"));
                LOG.info("[webwas-precheck] 에이전트 등록: " + name + " by " + by);
                Web.json(resp, 200, Map.of("name", name, "token", token));
            } else if (p.length == 3 && p[2].equals("group")) {
                String g = agents.setGroup(p[1], req.getParameter("group"));
                LOG.info("[webwas-precheck] 에이전트 그룹 변경: " + p[1] + " = " + (g.isEmpty() ? "(없음)" : g) + " by " + by);
                Web.json(resp, 200, Map.of("name", p[1], "group", g));
            } else if (p.length == 3 && p[2].equals("run")) {
                agents.requestRun(p[1]);
                LOG.info("[webwas-precheck] 에이전트 점검 요청: " + p[1] + " by " + by);
                Web.json(resp, 200, Map.of("requested", 1));
            } else if (p.length == 3 && p[2].equals("abort")) {
                boolean ok = agents.requestAbort(p[1]);
                LOG.info("[webwas-precheck] 에이전트 점검 중단 요청: " + p[1] + " → " + (ok ? "요청됨" : "점검 중 아님") + " by " + by);
                Web.json(resp, 200, Map.of("requested", ok));
            } else if (p.length == 3 && p[2].equals("scan-settings")) {
                agents.setScanSettings(p[1], parseIntParam(req.getParameter("recentDays")),
                        parseIntParam(req.getParameter("runTimeout")), parseIntParam(req.getParameter("maxLogScanMb")));
                LOG.info("[webwas-precheck] 에이전트 점검 설정: " + p[1] + " by " + by);
                Web.json(resp, 200, Map.of("ok", true));
            } else if (p.length == 3 && p[2].equals("token")) {
                String token = agents.rotateToken(p[1]);
                LOG.info("[webwas-precheck] 에이전트 토큰 재발급: " + p[1] + " by " + by);
                Web.json(resp, 200, Map.of("name", p[1], "token", token));
            } else if (p.length == 3 && p[2].equals("interval")) {
                agents.setInterval(p[1], parseHours(req.getParameter("hours")));
                Web.json(resp, 200, Map.of("ok", true));
            } else {
                Web.json(resp, 404, Map.of("error", "없는 주소입니다."));
            }
        } catch (IllegalArgumentException e) {
            Web.json(resp, 400, Map.of("error", e.getMessage()));
        }
    }

    private static LatestVersion requireProduct(Product p, LatestVersions lvs) {
        if (p == null) throw new IllegalArgumentException("제품(product)을 지정하세요: apache | wildfly | tomcat");
        return lvs.get(p);
    }

    /** 빈 값이면 0(지정 안 함). 숫자가 아니면 오류. */
    private static int parseIntParam(String s) {
        if (s == null || s.trim().isEmpty()) return 0;
        try {
            return Integer.parseInt(s.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("숫자만 입력하세요. (비우면 '지정 안 함')");
        }
    }

    private static int parseHours(String s) {
        try {
            return Integer.parseInt(s == null ? "24" : s.trim());
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("점검 주기는 숫자(시간)로 입력하세요.");
        }
    }

    private void upload(HttpServletRequest req, HttpServletResponse resp) throws IOException, ServletException {
        ReportStore store = Web.reports(getServletContext());
        List<Map<String, Object>> results = new ArrayList<>();
        for (Part part : req.getParts()) {
            if (!"files".equals(part.getName()) || part.getSubmittedFileName() == null) continue;
            Map<String, Object> r = new LinkedHashMap<>();
            r.put("file", part.getSubmittedFileName());
            try (InputStream in = part.getInputStream()) {
                String saved = store.saveUpload(part.getSubmittedFileName(), in.readNBytes((int) ReportStore.MAX_FILE_BYTES + 1));
                r.put("ok", true);
                r.put("saved", saved);
                LOG.info("[webwas-precheck] 리포트 업로드: " + saved + " by " + Web.user(req));
            } catch (IllegalArgumentException e) {
                r.put("ok", false);
                r.put("error", e.getMessage());
            }
            results.add(r);
        }
        if (results.isEmpty()) {
            Web.json(resp, 400, Map.of("error", "업로드할 파일이 없습니다."));
            return;
        }
        Web.json(resp, 200, results);
    }

    /**
     * 화면 데이터가 바뀌었는지 판단하는 값: 리포트 폴더 상태 + 최신 버전 기준 + 에이전트 접속 IP(이전 리포트의 IP 대신 표시).
     * 같으면 304 로 응답해 30초마다 같은 데이터를 다시 보내지 않음. (allReports() 를 먼저 불러 폴더 상태를 갱신한 뒤 호출)
     */
    private String etag(ReportStore store, String scope) {
        StringBuilder sb = new StringBuilder();
        sb.append(store.version()).append('|').append(scope).append('|').append(Web.latest(getServletContext()).summary());
        for (AgentStore.Agent a : Web.agents(getServletContext()).list()) sb.append('|').append(a.name).append('=').append(a.ip).append('#').append(a.group);
        IpGroupRules ipg = Web.ipGroups(getServletContext());
        if (ipg != null) sb.append('|').append(ipg.signature());
        // 예외를 등록·해제하거나 만료되면 판정이 바뀌므로 응답도 새로
        ExceptionStore ex = Web.exceptions(getServletContext());
        if (ex != null) sb.append('|').append(ex.signature(System.currentTimeMillis()));
        return "\"" + Integer.toHexString(sb.toString().hashCode()) + Long.toHexString(store.version()) + "\"";
    }

    /** 일자(점검 일시 앞 10자리)·제품·에이전트별 점검 건수와 침해 의심 건수. 최근 days 일만 */
    static Map<String, Object> daily(List<Report> all, int days) {
        java.time.LocalDate today = java.time.LocalDate.now();
        String from = today.minusDays(days - 1L).toString();
        Map<String, int[]> agg = new java.util.TreeMap<>();
        for (Report r : all) {
            String d = r.checkedAt == null || r.checkedAt.length() < 10 ? null : r.checkedAt.substring(0, 10);
            if (d == null || d.compareTo(from) < 0) continue;
            String k = d + "\t" + r.product.id + "\t" + (r.source == null ? "" : r.source);
            int[] v = agg.computeIfAbsent(k, x -> new int[2]);
            v[0]++;
            if ("compromise".equals(r.intrusionStatus())) v[1]++;
        }
        List<Object> rows = new ArrayList<>();
        agg.forEach((k, v) -> {
            String[] t = k.split("\t", -1);
            rows.add(List.of(t[0], t[1], t[2], v[0], v[1]));
        });
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("from", from);
        m.put("to", today.toString());
        m.put("rows", rows);                 // [일자, 제품, 에이전트("" = 수동 업로드), 점검 건수, 침해 의심 건수]
        m.put("totalReports", all.size());
        return m;
    }

    /**
     * 전체 리포트 (최신순). IP 기록이 없는 이전 스크립트 리포트는 보낸 에이전트의 접속 IP 를 대신 표시하도록 채움.
     */
    private List<Report> allReports(ReportStore store) {
        Map<String, String> agentIps = new java.util.HashMap<>();
        Map<String, String> agentGroups = new java.util.HashMap<>();
        for (AgentStore.Agent a : Web.agents(getServletContext()).list()) {
            if (a.ip != null) agentIps.put(a.name, a.ip);
            if (a.group != null && !a.group.isEmpty()) agentGroups.put(a.name, a.group);
        }
        List<Report> all = store.all();
        ExceptionStore ex = Web.exceptions(getServletContext());
        IpGroupRules ipg = Web.ipGroups(getServletContext());
        long now = System.currentTimeMillis();
        for (Report r : all) enrichOne(r, agentIps, agentGroups, ipg, ex, now);
        return all;
    }

    /** 리포트 한 건에 접속 IP(fallbackIp)·그룹·예외(위험 수용) 반영. 상세 창처럼 1건만 필요할 때 전체를 돌지 않기 위해 분리. */
    private void enrichOne(Report r, Map<String, String> agentIps, Map<String, String> agentGroups,
                           IpGroupRules ipg, ExceptionStore ex, long now) {
        r.fallbackIp = r.source == null ? null : agentIps.get(r.source);
        // 그룹: 에이전트에 직접 지정한 라벨이 우선, 없으면 IP 자동 규칙(리포트 IP·접속 IP 로 판정)
        String manual = r.source == null ? null : agentGroups.get(r.source);
        if (manual != null && !manual.isEmpty()) {
            r.group = manual;
        } else if (ipg != null) {
            List<String> cand = new ArrayList<>(r.ips);
            if (r.fallbackIp != null) cand.add(r.fallbackIp);
            r.group = ipg.matchAny(cand);
        } else {
            r.group = null;
        }
        if (ex != null) ex.apply(r, now);
    }

    /** 리포트 한 건만 보강 (상세 창용). 에이전트 IP·그룹 맵은 매번 만들지만 80대 기준 수십 μs 수준이라 전체 보강보다 훨씬 싸다. */
    private void enrichOne(Report r) {
        Map<String, String> agentIps = new java.util.HashMap<>();
        Map<String, String> agentGroups = new java.util.HashMap<>();
        for (AgentStore.Agent a : Web.agents(getServletContext()).list()) {
            if (a.ip != null) agentIps.put(a.name, a.ip);
            if (a.group != null && !a.group.isEmpty()) agentGroups.put(a.name, a.group);
        }
        enrichOne(r, agentIps, agentGroups, Web.ipGroups(getServletContext()),
                Web.exceptions(getServletContext()), System.currentTimeMillis());
    }

    /** 인스턴스별 최신 리포트 중 [4] 침해 흔적에 [위험]이 있는 것 */
    static List<Report> suspects(List<Report> all) {
        java.util.Set<String> seen = new java.util.HashSet<>();
        List<Report> out = new ArrayList<>();
        for (Report r : all) { // all() 은 최신순
            if (!seen.add(r.instanceKey())) continue;
            if ("compromise".equals(r.intrusionStatus())) out.add(r);
        }
        return out;
    }

    /** PDF 생성 실패 시 원인(예외 종류·메시지·관련 스택 프레임)을 사람이 읽을 문자열로. 화면/로그 진단용. */
    private static String pdfErrorDetail(Throwable e) {
        StringBuilder sb = new StringBuilder(e.toString());
        for (StackTraceElement el : e.getStackTrace()) {
            String cn = el.getClassName();
            if (cn.startsWith("com.webwas.precheck") || cn.startsWith("org.apache.pdfbox") || cn.startsWith("org.apache.fontbox")) {
                sb.append("\n  at ").append(el);
            }
        }
        for (Throwable c = e.getCause(); c != null && c != c.getCause(); c = c.getCause()) {
            sb.append("\n cause: ").append(c);
        }
        return sb.toString();
    }

    private static void sendPdf(HttpServletResponse resp, byte[] pdf, String fileName) throws IOException {
        resp.setContentType("application/pdf");
        resp.setHeader("Content-Disposition", "attachment; filename=\"" + fileName + "\"");
        resp.setHeader("Cache-Control", "no-store");
        resp.setContentLength(pdf.length);
        resp.getOutputStream().write(pdf);
    }

    private static String ascii(String s) {
        return s == null ? "unknown" : s.replaceAll("[^A-Za-z0-9.-]+", "_");
    }

    /** 예외(위험 수용) 등록: 리포트의 항목(섹션 + 문구)을 찾아 그 항목을 예외로 */
    private void addException(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        ReportStore store = Web.reports(getServletContext());
        String id = req.getParameter("report"), section = req.getParameter("section"), text = req.getParameter("text");
        Report r = id == null ? null : store.full(id);
        Report.Finding f = r == null ? null : r.findings.stream()
                .filter(x -> x.section.equals(section) && x.text.equals(text)).findFirst().orElse(null);
        if (f == null) {
            Web.json(resp, 404, Map.of("error", "리포트나 항목을 찾지 못했습니다. 화면을 새로 고친 뒤 다시 시도하세요."));
            return;
        }
        int days;
        try {
            days = Integer.parseInt(req.getParameter("days"));
        } catch (RuntimeException e) {
            days = 0;
        }
        try {
            ExceptionStore.Entry e = Web.exceptions(getServletContext()).add(r, f, req.getParameter("scope"), req.getParameter("reason"),
                    days, Web.user(req), System.currentTimeMillis());
            LOG.warning("[webwas-precheck] 예외(위험 수용) 등록: [" + f.level + "] " + f.text + " / 범위 " + e.scope + "=" + e.target
                    + " / " + days + "일 / 사유: " + e.reason + " by " + Web.user(req));
            Web.json(resp, 200, e.toMap(System.currentTimeMillis()));
        } catch (IllegalArgumentException e) {
            Web.json(resp, 400, Map.of("error", e.getMessage()));
        }
    }

    /** 점검 기록 초기화. 미리보기(dryRun) → 확인 문구(confirm=초기화)를 넣어 실행. 지운 리포트는 휴지통으로 */
    private void reset(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        String scope = req.getParameter("scope"), value = req.getParameter("value");
        ReportStore store = Web.reports(getServletContext());
        List<Report> picked;
        try {
            picked = ReportReset.select(store.all(), scope, value);
        } catch (IllegalArgumentException e) {
            Web.json(resp, 400, Map.of("error", e.getMessage()));
            return;
        }
        boolean agentState = "agent".equals(scope) && "true".equals(req.getParameter("agentState"));
        Map<String, Object> out = ReportReset.preview(picked);
        out.put("trashDays", ReportStore.trashDays());
        if ("true".equals(req.getParameter("dryRun"))) {
            out.put("dryRun", true);
            Web.json(resp, 200, out);
            return;
        }
        if (!ReportReset.CONFIRM_WORD.equals(req.getParameter("confirm"))) {
            Web.json(resp, 400, Map.of("error", "확인 문구가 맞지 않습니다. '" + ReportReset.CONFIRM_WORD + "' 를 입력하세요."));
            return;
        }
        int n = store.trash(picked.stream().map(r -> r.id).toList(), scope);
        boolean agentReset = agentState && Web.agents(getServletContext()).resetHistory(value.trim());
        java.nio.file.Path trash = store.lastTrash();
        LOG.warning("[webwas-precheck] 점검 기록 초기화(" + scope + (value == null ? "" : "=" + value) + "): 리포트 " + n + "건 휴지통으로"
                + (trash == null ? "" : " (" + trash + ")") + (agentReset ? ", 에이전트 상태 초기화" : "") + " by " + Web.user(req));
        out.put("count", n);
        out.put("trash", trash == null ? null : trash.getFileName().toString());
        out.put("agentReset", agentReset);
        Web.json(resp, 200, out);
    }

    private boolean requireAdmin(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        if (Web.isAdmin(req)) return true;
        Web.json(resp, 403, Map.of("error", "관리자만 사용할 수 있는 기능입니다."));
        return false;
    }

    private static String trim(String s) {
        return s == null ? null : s.trim();
    }
}
