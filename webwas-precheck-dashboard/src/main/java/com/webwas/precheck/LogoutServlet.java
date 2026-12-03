package com.webwas.precheck;

import jakarta.servlet.annotation.WebServlet;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import java.io.IOException;

/** POST /logout (CSRF 토큰은 AuthFilter 가 검사). */
@WebServlet("/logout")
public class LogoutServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws IOException {
        HttpSession s = req.getSession(false);
        String who = s == null ? null : (String) s.getAttribute(Web.S_USER);
        if (who != null) Web.audit(getServletContext()).record(System.currentTimeMillis(), who, req.getRemoteAddr(), "로그아웃");
        if (s != null) s.invalidate();
        resp.sendRedirect(req.getContextPath() + "/login");
    }
}
