using System;
using System.IO;
using System.Runtime.Serialization;
using System.Runtime.Serialization.Formatters.Binary;
using System.Text.Json;
using System.Web.Script.Serialization;
using Microsoft.AspNetCore.Mvc;

/*
 * Güvensiz seri durumdan çıkarma (CWE-502) örnekleri: dışarıdan gelen akış / metin
 * BinaryFormatter, NetDataContractSerializer ya da tür çözücülü JavaScriptSerializer ile
 * nesneye çevriliyor. Etiket, Deserialize / ReadObject satırındadır. SAFE ikizler türü sabit
 * serileştiriciler (System.Text.Json, DataContractSerializer, çözücüsüz JavaScriptSerializer)
 * ya da sunucunun kendi dosyası.
 */
public class DeserializationCases : ControllerBase
{
    [HttpPost("session")]
    public object ReadSession()
    {
        var formatter = new BinaryFormatter();
        return formatter.Deserialize(Request.Body); // VULN CWE-502
    }

    [HttpPost("session-json")]
    public object ReadSessionJson()
    {
        return JsonSerializer.DeserializeAsync<SessionDto>(Request.Body); // SAFE
    }

    [HttpGet("cart")]
    public object RestoreCart([FromQuery] string cart)
    {
        var bytes = Convert.FromBase64String(cart);
        using var stream = new MemoryStream(bytes);
        var serializer = new NetDataContractSerializer();
        return serializer.ReadObject(stream); // VULN CWE-502
    }

    [HttpGet("cart-safe")]
    public object RestoreCartSafe([FromQuery] string cart)
    {
        var bytes = Convert.FromBase64String(cart);
        using var stream = new MemoryStream(bytes);
        var serializer = new DataContractSerializer(typeof(CartDto));
        return serializer.ReadObject(stream); // SAFE
    }

    [HttpPost("profile")]
    public object ImportProfile([FromBody] string json)
    {
        var serializer = new JavaScriptSerializer(new SimpleTypeResolver());
        return serializer.DeserializeObject(json); // VULN CWE-502
    }

    [HttpPost("profile-safe")]
    public object ImportProfileSafe([FromBody] string json)
    {
        var serializer = new JavaScriptSerializer();
        return serializer.Deserialize<ProfileDto>(json); // SAFE
    }

    public object LoadDefaults()
    {
        using var file = File.OpenRead("/opt/app/defaults.bin");
        return new BinaryFormatter().Deserialize(file); // SAFE
    }
}

public class SessionDto { }
public class CartDto { }
public class ProfileDto { }
