package com.webwas.precheck;

import jakarta.servlet.ServletContext;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/** 서블릿 공통 도우미: 세션 키, CSRF 토큰, HTML 이스케이프, JSON 응답. */
final class Web {
    private Web() {}

    static final String S_USER = "precheck.user";
    static final String S_ROLE = "precheck.role";
    static final String S_MUST_CHANGE = "precheck.mustChange";
    static final String S_CSRF = "precheck.csrf";
    private static final SecureRandom RANDOM = new SecureRandom();

    static UserStore users(ServletContext c) {
        return (UserStore) c.getAttribute(AppInit.ATTR_USERS);
    }

    static ReportStore reports(ServletContext c) {
        return (ReportStore) c.getAttribute(AppInit.ATTR_REPORTS);
    }

    static IpGroupRules ipGroups(ServletContext c) {
        return (IpGroupRules) c.getAttribute(AppInit.ATTR_IPGROUPS);
    }

    static SiteSettings settings(ServletContext c) {
        return (SiteSettings) c.getAttribute(AppInit.ATTR_SETTINGS);
    }

    static ExceptionStore exceptions(ServletContext c) {
        return (ExceptionStore) c.getAttribute(AppInit.ATTR_EXCEPTIONS);
    }

    static AgentStore agents(ServletContext c) {
        return (AgentStore) c.getAttribute(AppInit.ATTR_AGENTS);
    }

    static LatestVersions latest(ServletContext c) {
        return (LatestVersions) c.getAttribute(AppInit.ATTR_LATEST);
    }

    static AuditLog audit(ServletContext c) {
        return (AuditLog) c.getAttribute(AppInit.ATTR_AUDIT);
    }

    /** 관리자 작업 1건을 감사 로그에 남김 (요청에서 사용자·IP 추출). 비밀번호·토큰 값은 넘기지 말 것. */
    static void audit(HttpServletRequest req, String action) {
        AuditLog a = audit(req.getServletContext());
        if (a != null) a.record(System.currentTimeMillis(), user(req), req.getRemoteAddr(), action);
    }

    static CveFeed cve(ServletContext c) {
        return (CveFeed) c.getAttribute(AppInit.ATTR_CVE);
    }

    static LoginThrottle throttle(ServletContext c) {
        return (LoginThrottle) c.getAttribute(AppInit.ATTR_THROTTLE);
    }

    static String newToken() {
        byte[] b = new byte[32];
        RANDOM.nextBytes(b);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(b);
    }

    static String csrf(HttpSession s) {
        String t = (String) s.getAttribute(S_CSRF);
        if (t == null) {
            t = newToken();
            s.setAttribute(S_CSRF, t);
        }
        return t;
    }

    static boolean csrfOk(HttpServletRequest req, String supplied) {
        HttpSession s = req.getSession(false);
        if (s == null || supplied == null) return false;
        String t = (String) s.getAttribute(S_CSRF);
        return t != null && MessageDigest.isEqual(t.getBytes(StandardCharsets.UTF_8), supplied.getBytes(StandardCharsets.UTF_8));
    }

    static String user(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        return s == null ? null : (String) s.getAttribute(S_USER);
    }

    static boolean isAdmin(HttpServletRequest req) {
        HttpSession s = req.getSession(false);
        return s != null && UserStore.ROLE_ADMIN.equals(s.getAttribute(S_ROLE));
    }

    static String esc(String s) {
        if (s == null) return "";
        StringBuilder sb = new StringBuilder(s.length());
        for (char c : s.toCharArray()) {
            switch (c) {
                case '<' -> sb.append("&lt;");
                case '>' -> sb.append("&gt;");
                case '&' -> sb.append("&amp;");
                case '"' -> sb.append("&quot;");
                case '\'' -> sb.append("&#39;");
                default -> sb.append(c);
            }
        }
        return sb.toString();
    }

    /**
     * 큰 JSON 응답용: 브라우저가 받을 수 있으면 gzip 으로 압축하고, ETag 가 같으면(바뀐 것 없음) 304 만 보냄.
     * etag 가 null 이면 비교하지 않음.
     */
    static void json(HttpServletRequest req, HttpServletResponse resp, Object body, String etag) throws IOException {
        resp.setHeader("Cache-Control", "no-store");
        if (etag != null) {
            resp.setHeader("ETag", etag);
            if (etag.equals(req.getHeader("If-None-Match"))) {
                resp.setStatus(304);
                return;
            }
        }
        byte[] bytes = Json.write(body).getBytes(StandardCharsets.UTF_8);
        resp.setStatus(200);
        resp.setContentType("application/json;charset=UTF-8");
        String ae = req.getHeader("Accept-Encoding");
        if (bytes.length > 2048 && ae != null && ae.toLowerCase(java.util.Locale.ROOT).contains("gzip")) {
            resp.setHeader("Content-Encoding", "gzip");
            resp.setHeader("Vary", "Accept-Encoding");
            try (java.util.zip.GZIPOutputStream gz = new java.util.zip.GZIPOutputStream(resp.getOutputStream(), 8192)) {
                gz.write(bytes);
            }
        } else {
            resp.setContentLength(bytes.length);
            resp.getOutputStream().write(bytes);
        }
    }

    static void json(HttpServletResponse resp, int status, Object body) throws IOException {
        resp.setStatus(status);
        resp.setContentType("application/json;charset=UTF-8");
        resp.setHeader("Cache-Control", "no-store");
        resp.getWriter().write(Json.write(body));
    }

    /** 화면 모드 전환 버튼 (로그인 화면에는 아이콘 묶음이 없어 SVG 를 직접 넣음) */
    private static final String THEME_BTN = "<button class=\"icon-btn theme-btn auth-theme\" type=\"button\" aria-label=\"밝은 화면으로 전환\">"
            + "<svg class=\"t-moon\" viewBox=\"0 0 24 24\"><path d=\"M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z\"/></svg>"
            + "<svg class=\"t-sun\" viewBox=\"0 0 24 24\"><circle cx=\"12\" cy=\"12\" r=\"4\"/>"
            + "<path d=\"M12 2v2M12 20v2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M2 12h2M20 12h2M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4\"/></svg></button>";

    /** 로그인/비밀번호 변경 화면 공통 HTML 틀. */
    static void page(HttpServletRequest req, HttpServletResponse resp, String title, String body) throws IOException {
        resp.setContentType("text/html;charset=UTF-8");
        resp.setHeader("Cache-Control", "no-store");
        String cp = esc(req.getContextPath());
        resp.getWriter().write("<!doctype html><html lang=\"ko\"><head><meta charset=\"utf-8\">"
                + "<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
                + "<title>" + esc(title) + "</title>"
                + "<script src=\"" + cp + "/static/theme.js\"></script>"
                + "<link rel=\"stylesheet\" href=\"" + cp + "/static/app.css\"></head>"
                + "<body class=\"auth-body\">" + THEME_BTN + "<main class=\"auth-card\">"
                + "<div class=\"brand\"><span class=\"brand-mark\" aria-hidden=\"true\"></span>Web·WAS 사전점검 대시보드</div>"
                + body + "</main></body></html>");
    }
}
