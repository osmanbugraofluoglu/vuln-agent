import java.sql.ResultSet;

/*
 * Fonksiyonlara (ve dosyalara) dağılmış SQL injection akışları.
 * Girdi burada (main args / metot parametresi) alınıyor; sorgu bazen burada, bazen
 * UserRepository'de oluşturuluyor; SQL her zaman UserRepository'de çalıştırılıyor.
 * Etiketler UserRepository.java'daki SQL API satırlarında.
 */
public class UserController {

    private final UserRepository repo = new UserRepository();

    public static void main(String[] args) throws Exception {
        UserController c = new UserController();
        if (args.length > 1) {
            c.show(args[0]);
            c.report(args[1]);
            c.rename(args[0], args[1]);
        }
        c.stats();
    }

    // Girdi -> show -> repo.findByName (sorgu orada birleştiriliyor)
    public ResultSet show(String name) throws Exception {
        return repo.findByName(name);
    }

    // Sorgu BURADA birleştirilip repo.run'a (genel çalıştırıcı) veriliyor
    public ResultSet report(String region) throws Exception {
        String sql = "SELECT * FROM sales WHERE region = '" + region + "'";
        return repo.run(sql);
    }

    // Aynı genel çalıştırıcı ailesi, ama sorgu tamamen sabit
    public ResultSet stats() throws Exception {
        return repo.runFixed("SELECT COUNT(*) FROM sales");
    }

    // Girdi iki seviye aşağıda güvenli yola gidiyor
    public void rename(String oldName, String newName) throws Exception {
        repo.updateName(oldName, newName);
    }
}
