package com.webwas.precheck;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class AuditLogTest {
    @TempDir
    Path tmp;

    @Test
    void recordAndReadNewestFirst() {
        AuditLog a = new AuditLog(tmp.resolve("audit.log"));
        assertTrue(a.recent(10).isEmpty(), "처음엔 비어 있음");
        a.record(1000, "admin", "10.0.0.5", "로그인 성공");
        a.record(2000, "admin", "10.0.0.5", "POST agents/web01/token");
        a.record(3000, "viewer", "10.0.0.9", "로그인 실패");
        List<Map<String, Object>> r = a.recent(10);
        assertEquals(3, r.size());
        assertEquals(3000L, r.get(0).get("at"), "최신 먼저");
        assertEquals("viewer", r.get(0).get("user"));
        assertEquals("POST agents/web01/token", r.get(1).get("action"));
        assertEquals("admin", r.get(2).get("user"));
        // 재적재해도 유지
        assertEquals(3, new AuditLog(tmp.resolve("audit.log")).recent(10).size());
    }

    @Test
    void tabsAndNewlinesAreSanitized() {
        AuditLog a = new AuditLog(tmp.resolve("audit.log"));
        a.record(1000, "ad\tmin", "1.1.1.1", "조작\n시도\t주입");  // 한 줄 깨짐 방지
        List<Map<String, Object>> r = a.recent(10);
        assertEquals(1, r.size(), "한 줄로 기록되어야 함");
        assertEquals("ad min", r.get(0).get("user"));
        assertEquals("조작 시도 주입", r.get(0).get("action"));
    }

    @Test
    void trimsWhenTooLarge() {
        AuditLog a = new AuditLog(tmp.resolve("audit.log"));
        int total = AuditLog.MAX * 2;   // TRIM_AT 를 충분히 초과하도록
        for (int i = 0; i < total; i++) a.record(i, "u", "ip", "act" + i);
        List<Map<String, Object>> r = a.recent(total + 5000);
        assertTrue(r.size() <= AuditLog.TRIM_AT, "상한(TRIM_AT) 이하로 정리됨: " + r.size());
        assertTrue(r.size() >= AuditLog.MAX, "최근 분량은 유지: " + r.size());
        // 최신 것은 남아 있어야
        assertEquals("act" + (total - 1), r.get(0).get("action"));
    }
}
