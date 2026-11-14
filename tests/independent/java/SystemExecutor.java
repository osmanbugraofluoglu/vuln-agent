package bench;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

public class SystemExecutor {

    // Reads the whole output of a started process.
    private String readAll(Process process) throws IOException {
        return new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
    }

    // Host is concatenated into a command string that Runtime.exec tokenizes.
    public String pingConcat(String host) throws IOException {
        Process p = Runtime.getRuntime().exec("ping -c 1 " + host); // VULN CWE-78
        return readAll(p);
    }

    // Host is concatenated into a string evaluated by a shell.
    public String pingShell(String host) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ping -c 1 " + host); // VULN CWE-78
        pb.redirectErrorStream(true);
        return readAll(pb.start());
    }

    // Insufficient sanitization: ; and & are removed, but $(), backticks, newlines and | still work. Still vulnerable.
    public String pingStripped(String host) throws IOException {
        String cleaned = host.replace(";", "").replace("&", "");
        ProcessBuilder pb = new ProcessBuilder("sh", "-c", "ping -c 1 " + cleaned); // VULN CWE-78
        return readAll(pb.start());
    }

    // Safe twin: strict hostname whitelist and no shell, host is a single argv element.
    public String pingValidated(String host) throws IOException {
        if (!host.matches("[A-Za-z0-9][A-Za-z0-9.-]{0,252}")) {
            throw new IllegalArgumentException("invalid host");
        }
        ProcessBuilder pb = new ProcessBuilder("ping", "-c", "1", host); // SAFE
        return readAll(pb.start());
    }

    // Safe twin: the number was already parsed into an int by the service.
    public String pingCount(int count) throws IOException {
        ProcessBuilder pb = new ProcessBuilder("ping", "-c", String.valueOf(count), "127.0.0.1"); // SAFE
        return readAll(pb.start());
    }
}
