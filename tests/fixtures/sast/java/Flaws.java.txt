// Deliberately flawed: every line marked as a flaw must be reported by the named rule.
package example;

import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.file.*;
import java.security.MessageDigest;
import java.security.cert.X509Certificate;
import java.sql.*;
import java.util.List;
import javax.net.ssl.*;
import javax.script.*;
import jakarta.servlet.http.*;
import org.springframework.expression.spel.standard.SpelExpressionParser;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.client.RestTemplate;
import org.yaml.snakeyaml.Yaml;

@RestController
class Flaws {
    private JdbcTemplate jdbc;
    private RestTemplate rest;
    private Connection connection;

    void users(HttpServletRequest request) throws Exception {
        String name = request.getParameter("name");
        Statement statement = connection.createStatement();
        statement.executeQuery("SELECT * FROM users WHERE name = '" + name + "'"); // FLAW sql-injection
        String sql = String.format("DELETE FROM users WHERE name = '%s'", name);
        statement.execute(sql); // FLAW sql-injection
        connection.prepareStatement("SELECT * FROM users ORDER BY " + request.getHeader("X-Sort")); // FLAW sql-injection
    }

    @GetMapping("/orders")
    Object orders(@RequestParam String status, @RequestParam("sort") String sort) {
        jdbc.update("DELETE FROM orders WHERE status = '" + status + "'"); // FLAW sql-injection
        return jdbc.queryForList("SELECT * FROM orders ORDER BY " + sort); // FLAW sql-injection
    }

    @PostMapping("/convert")
    void convert(@RequestBody String file) throws IOException {
        Runtime.getRuntime().exec("convert " + file + " out.png"); // FLAW command-injection
        new ProcessBuilder("sh", "-c", "convert " + file).start(); // FLAW command-injection
        new ProcessBuilder(List.of("bash", "-c", "convert " + file)).start(); // FLAW command-injection
        Runtime.getRuntime().exec(new String[] {"/bin/sh", "-c", "convert " + file}); // FLAW command-injection
    }

    @PostMapping("/calc")
    Object calc(@RequestParam String expr) throws ScriptException {
        ScriptEngine engine = new ScriptEngineManager().getEngineByName("js");
        engine.eval(expr); // FLAW code-injection
        return new SpelExpressionParser().parseExpression(expr).getValue(); // FLAW code-injection
    }

    void load(HttpServletRequest request) throws Exception {
        new ObjectInputStream(request.getInputStream()).readObject(); // FLAW unsafe-deserialization
        Yaml yaml = new Yaml();
        yaml.load(request.getReader()); // FLAW unsafe-deserialization
    }

    @GetMapping("/files/{name}")
    byte[] files(@PathVariable String name) throws IOException {
        new FileInputStream("/srv/files/" + name); // FLAW path-traversal
        new FileReader(new File("/srv/files", name)); // FLAW path-traversal
        return Files.readAllBytes(Paths.get("/srv/files", name)); // FLAW path-traversal
    }

    @GetMapping("/fetch")
    Object fetch(@RequestParam String url, @RequestParam String host) throws Exception {
        new URL(url).openStream(); // FLAW ssrf
        URL status = new URL("https://" + host + "/status");
        status.openConnection(); // FLAW ssrf
        HttpRequest.newBuilder(URI.create(url)).build(); // FLAW ssrf
        return rest.getForObject(url, String.class); // FLAW ssrf
    }

    static class TrustAll implements X509TrustManager {
        public void checkClientTrusted(X509Certificate[] chain, String type) {}
        public void checkServerTrusted(X509Certificate[] chain, String type) {} // FLAW tls-verification-off
        public X509Certificate[] getAcceptedIssuers() { return null; }
    }

    void unverified(HttpsURLConnection connection) {
        connection.setHostnameVerifier((host, session) -> true); // FLAW tls-verification-off
    }

    String store(String password, User user) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("MD5");
        digest.digest(password.getBytes()); // FLAW weak-password-hash
        MessageDigest.getInstance("SHA-1").digest(user.getPassword().getBytes()); // FLAW weak-password-hash
        return DigestUtils.md5Hex(password); // FLAW weak-password-hash
    }
}
