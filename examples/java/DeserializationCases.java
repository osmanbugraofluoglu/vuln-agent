import java.beans.XMLDecoder;
import java.io.ByteArrayInputStream;
import java.io.FileInputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;
import java.util.Base64;
import javax.servlet.http.HttpServletRequest;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;

/*
 * Güvensiz seri durumdan çıkarma (CWE-502) örnekleri: dışarıdan gelen bayt akışı / metin
 * ObjectInputStream.readObject / XMLDecoder.readObject ile nesneye çevriliyor. Etiket,
 * readObject satırındadır. SAFE ikizler: sınıf filtresi (ObjectInputFilter) kurulmuş ya da
 * veri sunucunun kendi dosyasından geliyor.
 */
public class DeserializationCases {

    public Object readSession(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        return in.readObject(); // VULN CWE-502
    }

    public Object readSessionFiltered(HttpServletRequest request) throws Exception {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.dto.*;!*"));
        return in.readObject(); // SAFE
    }

    // Çerezdeki Base64 metin çözülüp nesneye çevriliyor
    @GetMapping("/cart")
    public Object restoreCart(@CookieValue("cart") String encodedCart) throws Exception {
        byte[] raw = Base64.getDecoder().decode(encodedCart);
        try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
            return in.readObject(); // VULN CWE-502
        }
    }

    // Sunucunun kendi dosyası: dışarıdan gelen veri yok
    public Object loadDefaults() throws Exception {
        try (ObjectInputStream in = new ObjectInputStream(new FileInputStream("/opt/app/defaults.bin"))) {
            return in.readObject(); // SAFE
        }
    }

    public Object importLayout(HttpServletRequest request) throws Exception {
        XMLDecoder decoder = new XMLDecoder(request.getInputStream());
        return decoder.readObject(); // VULN CWE-502
    }

    public Object bundledLayout() throws Exception {
        XMLDecoder decoder = new XMLDecoder(getClass().getResourceAsStream("/layout.xml"));
        return decoder.readObject(); // SAFE
    }
}
