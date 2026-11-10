import org.springframework.web.bind.annotation.*;
import org.springframework.stereotype.*;
import java.io.*;

@RestController
@RequestMapping("/api/raw-files")
public class RawFileCases {

    private final RawFileService service;

    public RawFileCases(RawFileService service) {
        this.service = service;
    }

    // Girdi doğrudan Service katmanına aktarılıyor
    @GetMapping("/read")
    public void readFile(@RequestParam String filename) throws IOException {
        service.readFile(filename);
    }

    // Güvenli okuma için girdi Service katmanına aktarılıyor
    @GetMapping("/read-safe")
    public void readFileSafe(@RequestParam String filename) throws IOException {
        service.readFileSafe(filename);
    }
}

@Service
class RawFileService {

    private final RawFileRepository repository;

    RawFileService(RawFileRepository repository) {
        this.repository = repository;
    }

    public void readFile(String filename) throws IOException {
        repository.readFile(filename);
    }

    public void readFileSafe(String filename) throws IOException {
        repository.readFileSafe(filename);
    }
}

@Repository
class RawFileRepository {

    // VULN: Girdi hiçbir kontrolden geçmeden doğrudan dosya yoluna ekleniyor
    public void readFile(String filename) throws IOException {
        File file = new File("/var/www/uploads/" + filename);
        FileInputStream fis = new FileInputStream(file); // VULN CWE-22
        fis.close();
    }

    // SAFE: Beyaz liste (whitelist) ile sadece belirli dosyalara izin veriliyor
    public void readFileSafe(String filename) throws IOException {
        String safeFilename = "default.txt";
        if (filename.equals("report.pdf") || filename.equals("summary.txt")) {
            safeFilename = filename;
        }
        File file = new File("/var/www/uploads/" + safeFilename);
        FileInputStream fis = new FileInputStream(file); // SAFE
        fis.close();
    }
}
