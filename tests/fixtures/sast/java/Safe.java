// The safe form of each flaw: no rule may report any line. The marks say what each covers.
package example;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.sql.*;
import java.util.*;
import javax.net.ssl.*;
import jakarta.servlet.http.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;

@RestController
class Safe {
    private static final String BASE_URL = System.getenv("API_BASE_URL");
    private static final Set<String> HOSTS = Set.of("api.example.com");
    private static final Set<String> ORDERS = Set.of("asc", "desc");
    private JdbcTemplate jdbc;
    private RestTemplate rest;
    private Connection connection;

    void users(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        PreparedStatement statement = connection.prepareStatement("SELECT * FROM users WHERE name = ?"); // SAFE sql-injection
        statement.setString(1, name);
        statement.executeQuery(); // SAFE sql-injection
        int limit = Integer.parseInt(request.getParameter("limit"));
        connection.createStatement().executeQuery("SELECT * FROM users LIMIT " + limit); // SAFE sql-injection
    }

    @GetMapping("/orders/{id}")
    Object orders(@PathVariable long id, @RequestParam String status, @RequestParam String order) {
        jdbc.update("DELETE FROM orders WHERE status = ?", status); // SAFE sql-injection
        jdbc.queryForList("SELECT * FROM orders WHERE id = " + id); // SAFE sql-injection
        if (!ORDERS.contains(order)) {
            throw new IllegalArgumentException("order");
        }
        return jdbc.queryForList("SELECT * FROM orders ORDER BY name " + order); // SAFE sql-injection
    }

    @PostMapping("/convert")
    void convert(@RequestBody String file) throws IOException {
        new ProcessBuilder("convert", file, "out.png").start(); // SAFE command-injection
        new ProcessBuilder(List.of("convert", file, "out.png")).start(); // SAFE command-injection
        Runtime.getRuntime().exec(new String[] {"convert", file, "out.png"}); // SAFE command-injection
    }

    @PostMapping("/calc")
    Object calc(@RequestParam String expr) {
        Integer.parseInt(expr); // SAFE code-injection
        return new SpelExpressionParser().parseExpression("name.length()").getValue(expr); // SAFE code-injection
    }

    void load(HttpServletRequest request) throws Exception {
        new ObjectMapper().readValue(request.getInputStream(), Order.class); // SAFE unsafe-deserialization
        new ObjectInputStream(new FileInputStream("/srv/state.bin")).readObject(); // SAFE unsafe-deserialization
    }

    @GetMapping("/files/{name}")
    byte[] files(@PathVariable String name) throws IOException {
        Files.readAllBytes(Paths.get("/srv/files", FilenameUtils.getName(name))); // SAFE path-traversal
        Files.readAllBytes(Paths.get("/srv/files").resolve(Paths.get(name).getFileName())); // SAFE path-traversal
        Path target = Paths.get("/srv/files", name).normalize();
        if (!target.startsWith("/srv/files")) {
            throw new FileNotFoundException(name);
        }
        return Files.readAllBytes(target); // SAFE path-traversal
    }

    @GetMapping("/fetch")
    Object fetch(@RequestParam String name, @RequestParam String url) throws Exception {
        rest.getForObject("https://api.example.com/users/" + name, String.class); // SAFE ssrf
        rest.getForObject("https://api.example.com/users/{name}", String.class, name); // SAFE ssrf
        rest.getForObject(BASE_URL + "/users/" + name, String.class); // SAFE ssrf
        URI target = URI.create(url);
        if (!HOSTS.contains(target.getHost())) {
            throw new IllegalArgumentException("host");
        }
        return HttpRequest.newBuilder(target).build(); // SAFE ssrf
    }

    static class Pinned implements X509TrustManager {
        private X509TrustManager inner;
        public void checkClientTrusted(X509Certificate[] chain, String type) {}
        public void checkServerTrusted(X509Certificate[] chain, String type) throws java.security.cert.CertificateException {
            inner.checkServerTrusted(chain, type); // SAFE tls-verification-off
        }
        public X509Certificate[] getAcceptedIssuers() { return inner.getAcceptedIssuers(); }
    }

    String store(String password, byte[] body) throws Exception {
        MessageDigest.getInstance("SHA-1").digest(body); // SAFE weak-password-hash
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(password.getBytes()); // SAFE weak-password-hash
        return new BCryptPasswordEncoder().encode(password); // SAFE weak-password-hash
    }

    @PostMapping("/uploads")
    void upload(@RequestParam MultipartFile report, Path folder) throws Exception {
        Files.copy(report.getInputStream(), folder.resolve(UUID.randomUUID().toString())); // SAFE path-traversal
    }
}
