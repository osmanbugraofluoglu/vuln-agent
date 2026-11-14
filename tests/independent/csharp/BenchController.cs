using Bench.Services;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Controllers
{
    [ApiController]
    [Route("bench")]
    public class BenchController : ControllerBase
    {
        private readonly BenchService _service;

        public BenchController(BenchService service)
        {
            _service = service;
        }

        // SQLi chain (+ concatenation): Controller -> Service -> Repository.
        [HttpGet("users/concat")]
        public IActionResult UsersConcat([FromQuery] string name)
        {
            return Ok(_service.SearchByNameConcat(name));
        }

        // SQLi chain (string.Format), input via Request.Query.
        [HttpGet("users/format")]
        public IActionResult UsersFormat()
        {
            string name = Request.Query["name"].ToString();
            return Ok(_service.SearchByNameFormat(name));
        }

        // SQLi chain (StringBuilder).
        [HttpGet("users/builder")]
        public IActionResult UsersBuilder([FromQuery] string name)
        {
            return Ok(_service.SearchByNameBuilder(name));
        }

        // SQLi chain ($"..." interpolation).
        [HttpGet("users/interpolated")]
        public IActionResult UsersInterpolated()
        {
            return Ok(_service.SearchByNameInterpolated(Request.Query["name"].ToString()));
        }

        // SQLi chain (cmd.CommandText assignment).
        [HttpGet("users/commandtext")]
        public IActionResult UsersCommandText([FromQuery] string name)
        {
            return Ok(_service.SearchByNameCommandText(name));
        }

        // SQLi chain with insufficient quote stripping.
        [HttpGet("users/stripped")]
        public IActionResult UsersStripped()
        {
            return Ok(_service.SearchByNameStripped(Request.Query["name"].ToString()));
        }

        // Safe twin: parameterized query.
        [HttpGet("users/parameterized")]
        public IActionResult UsersParameterized([FromQuery] string name)
        {
            return Ok(_service.SearchByNameSafe(name));
        }

        // Safe chain: int.Parse in the service.
        [HttpGet("users/by-id")]
        public IActionResult UsersById([FromQuery] string id)
        {
            return Ok(_service.SearchById(id));
        }

        // Unsafe ORDER BY chain.
        [HttpGet("users/sorted")]
        public IActionResult UsersSorted()
        {
            return Ok(_service.ListSortedUnsafe(Request.Query["sort"].ToString()));
        }

        // Safe ORDER BY chain (whitelist).
        [HttpGet("users/sorted-safe")]
        public IActionResult UsersSortedSafe([FromQuery] string sort)
        {
            return Ok(_service.ListSortedSafe(sort));
        }

        // Parameters exist, but the LIKE term is concatenated.
        [HttpGet("users/like")]
        public IActionResult UsersLike([FromQuery] string q)
        {
            return Ok(_service.SearchLikeBroken(q));
        }

        // Safe LIKE twin.
        [HttpGet("users/like-safe")]
        public IActionResult UsersLikeSafe([FromQuery] string q)
        {
            return Ok(_service.SearchLikeSafe(q));
        }

        // Deep chain: the service builds a WHERE fragment and the repository executes it.
        [HttpGet("users/by-role")]
        public IActionResult UsersByRole()
        {
            return Ok(_service.SearchByRole(Request.Query["role"].ToString()));
        }

        // Safe deep chain: the role selects a constant fragment.
        [HttpGet("users/by-role-safe")]
        public IActionResult UsersByRoleSafe([FromQuery] string role)
        {
            return Ok(_service.SearchByRoleSafe(role));
        }

        // Constants only.
        [HttpGet("users/all")]
        public IActionResult UsersAll()
        {
            return Ok(_service.ListAll());
        }

        // Command injection chain (concatenated Arguments).
        [HttpGet("ping/concat")]
        public IActionResult PingConcat([FromQuery] string host)
        {
            return Ok(_service.PingConcat(host));
        }

        // Command injection chain (interpolated Arguments).
        [HttpGet("ping/interpolated")]
        public IActionResult PingInterpolated()
        {
            return Ok(_service.PingInterpolated(Request.Query["host"].ToString()));
        }

        // Command injection chain (constructor arguments).
        [HttpGet("lookup/inline")]
        public IActionResult LookupInline([FromQuery] string host)
        {
            return Ok(_service.LookupInline(host));
        }

        // Command injection chain with insufficient stripping.
        [HttpGet("ping/stripped")]
        public IActionResult PingStripped()
        {
            return Ok(_service.PingStripped(Request.Query["host"].ToString()));
        }

        // Safe twin: whitelist plus ArgumentList.
        [HttpGet("ping/validated")]
        public IActionResult PingValidated([FromQuery] string host)
        {
            return Ok(_service.PingValidated(host));
        }

        // Safe twin: numeric argument only.
        [HttpGet("ping/count")]
        public IActionResult PingCount([FromQuery] string count)
        {
            return Ok(_service.PingCount(count));
        }

        // Path traversal chain (Path.Combine).
        [HttpGet("files/combine")]
        public IActionResult FilesCombine([FromQuery] string name)
        {
            return Ok(_service.ReadCombine(name));
        }

        // Path traversal chain (string concatenation).
        [HttpGet("files/concat")]
        public IActionResult FilesConcat()
        {
            return Ok(_service.ReadConcat(Request.Query["name"].ToString()));
        }

        // Path traversal chain with insufficient ../ stripping.
        [HttpGet("files/stripped")]
        public IActionResult FilesStripped([FromQuery] string name)
        {
            return Ok(_service.ReadStripped(name));
        }

        // Safe twin: GetFullPath plus prefix check.
        [HttpGet("files/resolved")]
        public IActionResult FilesResolved([FromQuery] string name)
        {
            return Ok(_service.ReadResolved(name));
        }

        // Safe twin: file name only.
        [HttpGet("files/name-only")]
        public IActionResult FilesNameOnly()
        {
            return Ok(_service.ReadNameOnly(Request.Query["name"].ToString()));
        }

        // Safe twin: lookup key.
        [HttpGet("files/by-key")]
        public IActionResult FilesByKey([FromQuery] string key)
        {
            return Ok(_service.ReadByKey(key));
        }

        // Reflected XSS chain (interpolation).
        [HttpGet("greet/interpolated")]
        public IActionResult GreetInterpolated([FromQuery] string name)
        {
            return _service.GreetInterpolated(name);
        }

        // Reflected XSS chain (concatenation).
        [HttpGet("greet/concat")]
        public IActionResult GreetConcat()
        {
            return _service.GreetConcat(Request.Query["name"].ToString());
        }

        // Reflected XSS chain with insufficient <script> stripping.
        [HttpGet("greet/stripped")]
        public IActionResult GreetStripped([FromQuery] string name)
        {
            return _service.GreetStripped(name);
        }

        // Safe twin: HtmlEncoder.
        [HttpGet("greet/encoded")]
        public IActionResult GreetEncoded([FromQuery] string name)
        {
            return _service.GreetEncoded(name);
        }

        // Safe twin: WebUtility.HtmlEncode.
        [HttpGet("greet/webutility")]
        public IActionResult GreetWebUtility()
        {
            return _service.GreetWebUtility(Request.Query["name"].ToString());
        }

        // Safe twin: numeric value only.
        [HttpGet("greet/visitor")]
        public IActionResult Visitor([FromQuery] string n)
        {
            return _service.Visitor(n);
        }
    }
}
