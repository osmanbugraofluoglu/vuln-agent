package bench;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Map;

public class FileStore {

    private static final String BASE_DIR = "/srv/app/files/";
    private static final Map<String, String> ALLOWED = Map.of("readme", "readme.txt", "terms", "terms.txt");

    // Name is concatenated onto the base directory.
    public String readConcat(String name) throws IOException {
        return Files.readString(Paths.get(BASE_DIR + name)); // VULN CWE-22
    }

    // Name goes through File(parent, child), which does not stop ../ either.
    public String readViaStream(String name) throws IOException {
        try (FileInputStream in = new FileInputStream(new File(BASE_DIR, name))) { // VULN CWE-22
            return new String(in.readAllBytes(), StandardCharsets.UTF_8);
        }
    }

    // Insufficient sanitization: a single pass removing ../ is bypassed by ....// and absolute paths. Still vulnerable.
    public String readStripped(String name) throws IOException {
        String cleaned = name.replace("../", "");
        return Files.readString(Paths.get(BASE_DIR + cleaned)); // VULN CWE-22
    }

    // Safe twin: the resolved path must stay inside the base directory.
    public String readResolved(String name) throws IOException {
        Path base = Paths.get(BASE_DIR).toAbsolutePath().normalize();
        Path target = base.resolve(name).normalize();
        if (!target.startsWith(base)) {
            throw new SecurityException("path escapes base directory");
        }
        return Files.readString(target); // SAFE
    }

    // Safe twin: only the last path element is kept.
    public String readNameOnly(String name) throws IOException {
        String leaf = Paths.get(name).getFileName().toString();
        return Files.readString(Paths.get(BASE_DIR + leaf)); // SAFE
    }

    // Safe twin: the user value is only a lookup key into a fixed map.
    public String readByKey(String key) throws IOException {
        return Files.readString(Paths.get(BASE_DIR + ALLOWED.getOrDefault(key, "readme.txt"))); // SAFE
    }
}
