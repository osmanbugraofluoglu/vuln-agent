using System.IO;
using Microsoft.AspNetCore.Mvc;

/*
 * Nesne / yapıcı üzerinden akış (C#): kirli değerle oluşturulan nesne kirlidir
 * (new FileInfo(kirli) -> fi; File.ReadAllText(fi.FullName) hedeftir). SAFE ikizler sadece dosya
 * adını kullanıyor.
 */
public class ObjectFlowCases : ControllerBase
{
    private const string UploadDir = "/var/uploads/";

    [HttpGet("upload")]
    public string ReadUpload([FromQuery] string file)
    {
        var info = new FileInfo(UploadDir + file);
        return System.IO.File.ReadAllText(info.FullName); // VULN CWE-22
    }

    [HttpGet("upload-safe")]
    public string ReadUploadSafe([FromQuery] string file)
    {
        var info = new FileInfo(UploadDir + Path.GetFileName(file));
        return System.IO.File.ReadAllText(info.FullName); // SAFE
    }
}
