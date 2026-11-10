
import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import jakarta.servlet.http.HttpServletRequest;
import org.springframework.web.util.HtmlUtils;
import java.io.*;
import java.nio.file.*;
import java.util.*;

@RestController
@RequestMapping("/api/files")
public class WebSecurityCases {

    private final VulnerableFileService vulnerableService;
    private final SafeFileService safeService;

    public WebSecurityCases(VulnerableFileService vulnerableService,
                            SafeFileService safeService) {
        this.vulnerableService = vulnerableService;
        this.safeService = safeService;
    }

    // VULN: User-controlled input is used to construct a shell command.
    @GetMapping("/command")
    public String executeCommand(HttpServletRequest request) throws IOException {
        String filename = request.getParameter("filename");
        return vulnerableService.executeFileCommand(filename);
    }

    // SAFE: Only a predefined executable and separately supplied arguments are used.
    @GetMapping("/command-safe")
    public String executeCommandSafe(@RequestParam String filename)
            throws IOException {
        return safeService.executeAllowedCommand(filename);
    }

    // VULN: Request input is forwarded through the service to a filesystem operation.
    @GetMapping("/download")
    public String download(@RequestParam String filename) throws IOException {
        return vulnerableService.readFile(filename);
    }

    // SAFE: The normalized path must remain inside the designated directory.
    @GetMapping("/download-safe")
    public String downloadSafe(@RequestParam String filename) throws IOException {
        return safeService.readFile(filename);
    }

    // VULN: Untrusted input is returned as executable HTML.
    @GetMapping(value = "/profile", produces = "text/html")
    public String profile(HttpServletRequest request) {
        String displayName = request.getParameter("name");
        return "<html><body><h1>Welcome " + displayName + "</h1></body></html>";
    }

    // SAFE: HTML special characters are encoded before rendering.
    @GetMapping(value = "/profile-safe", produces = "text/html")
    public String profileSafe(@RequestParam String name) {
        String encoded = HtmlUtils.htmlEscape(name);
        return "<html><body><h1>Welcome " + encoded + "</h1></body></html>";
    }
}

@Service
class VulnerableFileService {

    private final VulnerableFileRepository repository;

    VulnerableFileService(VulnerableFileRepository repository) {
        this.repository = repository;
    }

    public String executeFileCommand(String filename) throws IOException {
        return repository.runCommand(filename);
    }

    public String readFile(String filename) throws IOException {
        return repository.read(filename);
    }
}

@Repository
class VulnerableFileRepository {

    // VULN: Untrusted input reaches a shell interpreter.
    public String runCommand(String filename) throws IOException {
        String command = "cat " + filename;
        Process process = new ProcessBuilder("sh", "-c", command).start(); // VULN CWE-78
        return new String(process.getInputStream().readAllBytes());
    }

    // VULN: User-controlled filename is resolved without directory containment validation.
    public String read(String filename) throws IOException {
        Path path = Paths.get("/var/app/uploads", filename);
        return Files.readString(path); // VULN CWE-22
    }
}

@Service
class SafeFileService {

    private final SafeFileRepository repository;

    SafeFileService(SafeFileRepository repository) {
        this.repository = repository;
    }

    public String executeAllowedCommand(String filename) throws IOException {
        return repository.runAllowedCommand(filename);
    }

    public String readFile(String filename) throws IOException {
        return repository.read(filename);
    }
}

@Repository
class SafeFileRepository {

    // SAFE: Only predefined filenames are accepted; no shell interpreter is invoked.
    public String runAllowedCommand(String filename) throws IOException {
        Set<String> allowedFiles = Set.of("report.txt", "summary.txt");
        if (!allowedFiles.contains(filename)) {
            throw new SecurityException("Invalid filename");
        }
        Process process = new ProcessBuilder("cat", filename).start();
        return new String(process.getInputStream().readAllBytes());
    }

    // SAFE: Normalization and directory containment validation prevent traversal.
    public String read(String filename) throws IOException {
        Path base = Paths.get("/var/app/uploads").toRealPath();
        Path target = base.resolve(filename).normalize();
        if (!target.startsWith(base) || !Files.isRegularFile(target)) {
            throw new SecurityException("Invalid file path");
        }
        return Files.readString(target);
    }
}
