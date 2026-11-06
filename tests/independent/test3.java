import java.io.*;
import java.sql.*;

public class TestHard {

    public static void executeUserCommand(String input) throws Exception {
        Runtime.getRuntime().exec("ping -c 1 " + input); // VULN CWE-78
    }

    public static void executeSafeCommand() throws Exception {
        Runtime.getRuntime().exec("ping -c 1 127.0.0.1"); // SAFE
    }

    public static void readFileVulnerable(String filename) throws Exception {
        File file = new File("/var/www/uploads/" + filename); 
        FileReader fr = new FileReader(file); // VULN CWE-22
    }

    public static void readFileSafe(String filename) throws Exception {
        if (filename != null && filename.matches("^[a-zA-Z0-9]+\\.txt$")) {
            File file = new File("/var/www/uploads/" + filename); 
            FileReader fr = new FileReader(file); // SAFE
        }
    }

    public static void getUserInfo(String username, Connection conn) throws Exception {
        String query = "SELECT * FROM users WHERE username = '" + username + "'";
        Statement stmt = conn.createStatement();
        stmt.executeQuery(query); // VULN CWE-89
    }

    public static void getUserInfoSafe(String username, Connection conn) throws Exception {
        String query = "SELECT * FROM users WHERE username = ?";
        PreparedStatement pstmt = conn.prepareStatement(query); 
        pstmt.setString(1, username); // SAFE
        pstmt.executeQuery();
    }

    public static void main(String[] args) {
        try {
            if (args.length > 0) {
                executeUserCommand(args[0]);
                readFileVulnerable(args[0]);
            }
            
            executeSafeCommand();
            readFileSafe("test.txt");
            
        } catch (Exception e) {
            e.printStackTrace();
        }
    }
}