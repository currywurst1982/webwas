package com.webwas.precheck;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * 관리자 작업 감사 로그. 한 줄 = "epochMillis \t 사용자 \t IP \t 작업" (TSV).
 * 비밀번호·토큰 같은 값은 기록하지 않는다(호출부에서 작업 설명만 넘김).
 * 너무 커지지 않도록 MAX 줄을 넘으면 최근 분량만 남기고 다시 쓴다.
 */
public final class AuditLog {

    static final int MAX = 5000;          // 정리 후 남기는 줄 수
    static final int TRIM_AT = (int) (MAX * 1.4);   // 이 줄 수를 넘으면 MAX 로 정리 (파일 크기 상한 ≈ TRIM_AT)

    private final Path file;

    public AuditLog(Path file) {
        this.file = file;
    }

    /** 한 줄 기록. 필드의 탭·개행은 공백으로 바꿔 한 줄을 보장. */
    public synchronized void record(long now, String user, String ip, String action) {
        String line = now + "\t" + clean(user) + "\t" + clean(ip) + "\t" + clean(action) + "\n";
        try {
            Files.createDirectories(file.toAbsolutePath().getParent());
            Files.writeString(file, line, StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
            trimIfLarge();
        } catch (IOException e) {
            // 감사 로그 실패가 본 기능을 막지 않도록 조용히 무시 (서버 로그에만)
            System.getLogger(AuditLog.class.getName()).log(System.Logger.Level.WARNING,
                    "[webwas-precheck] 감사 로그 기록 실패: " + e.getMessage());
        }
    }

    /** 최근 n건 (최신 먼저). */
    public synchronized List<Map<String, Object>> recent(int n) {
        List<Map<String, Object>> out = new ArrayList<>();
        if (!Files.isRegularFile(file)) return out;
        List<String> lines;
        try {
            lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        } catch (IOException e) {
            return out;
        }
        int from = Math.max(0, lines.size() - Math.max(1, n));
        for (int i = lines.size() - 1; i >= from; i--) {   // 최신 먼저
            Map<String, Object> m = parse(lines.get(i));
            if (m != null) out.add(m);
        }
        return out;
    }

    private static Map<String, Object> parse(String line) {
        if (line == null || line.isBlank()) return null;
        String[] f = line.split("\t", 4);
        if (f.length < 4) return null;
        long at;
        try {
            at = Long.parseLong(f[0].trim());
        } catch (NumberFormatException e) {
            return null;
        }
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("at", at);
        m.put("user", f[1]);
        m.put("ip", f[2]);
        m.put("action", f[3]);
        return m;
    }

    private void trimIfLarge() throws IOException {
        List<String> lines = Files.readAllLines(file, StandardCharsets.UTF_8);
        if (lines.size() <= TRIM_AT) return;
        List<String> keep = lines.subList(lines.size() - MAX, lines.size());
        Path tmp = Files.createTempFile(file.toAbsolutePath().getParent(), ".audit", ".tmp");
        Files.write(tmp, keep, StandardCharsets.UTF_8);
        Files.move(tmp, file, java.nio.file.StandardCopyOption.REPLACE_EXISTING, java.nio.file.StandardCopyOption.ATOMIC_MOVE);
    }

    private static String clean(String s) {
        if (s == null || s.isEmpty()) return "-";
        String t = s.replace('\t', ' ').replace('\n', ' ').replace('\r', ' ').trim();
        if (t.length() > 500) t = t.substring(0, 500) + "…";
        return t.isEmpty() ? "-" : t;
    }
}
