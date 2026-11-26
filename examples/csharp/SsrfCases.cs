using System;
using System.Collections.Generic;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

/*
 * Sunucu taraflı istek sahteciliği (SSRF, CWE-918) örnekleri: sunucu, adresini kullanıcının
 * verdiği bir yere istek atıyor. Etiket, adresin istek API'sine verildiği satırdadır
 * (HttpClient.GetStringAsync / GetAsync, new HttpRequestMessage, WebClient, WebRequest.Create).
 * SAFE ikizler hostu izin listesiyle / sabit hostla karşılaştırıyor ya da adres sabit.
 */
public class SsrfCases : ControllerBase
{
    private static readonly HashSet<string> AllowedHosts = new HashSet<string> { "api.partner.example", "cdn.example" };
    private readonly HttpClient _http = new HttpClient();

    [HttpGet("preview")]
    public async Task<string> Preview([FromQuery] string url)
    {
        return await _http.GetStringAsync(url); // VULN CWE-918
    }

    [HttpGet("preview-safe")]
    public async Task<string> PreviewSafe([FromQuery] string url)
    {
        var uri = new Uri(url);
        if (!AllowedHosts.Contains(uri.Host))
        {
            return "host not allowed";
        }
        return await _http.GetStringAsync(uri); // SAFE
    }

    [HttpGet("image")]
    public byte[] Image([FromQuery] string src)
    {
        using var web = new WebClient();
        return web.DownloadData(src); // VULN CWE-918
    }

    [HttpGet("image-safe")]
    public byte[] ImageSafe([FromQuery] string src)
    {
        var uri = new Uri(src);
        if (uri.Host != "cdn.example")
        {
            return Array.Empty<byte>();
        }
        using var web = new WebClient();
        return web.DownloadData(uri); // SAFE
    }

    [HttpPost("webhook")]
    public async Task<int> Webhook([FromForm] string callback)
    {
        var message = new HttpRequestMessage(HttpMethod.Post, callback); // VULN CWE-918
        var response = await _http.SendAsync(message);
        return (int)response.StatusCode;
    }

    [HttpGet("status")]
    public async Task<string> Status()
    {
        return await _http.GetStringAsync("https://status.example/health"); // SAFE
    }

    [HttpGet("legacy")]
    public WebResponse Legacy()
    {
        var request = WebRequest.Create(Request.Query["target"]); // VULN CWE-918
        return request.GetResponse();
    }
}
