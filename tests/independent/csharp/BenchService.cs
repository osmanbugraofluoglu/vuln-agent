using System.Collections.Generic;
using Bench.Infrastructure;
using Bench.Repositories;
using Microsoft.AspNetCore.Mvc;

namespace Bench.Services
{
    public class BenchService
    {
        private static readonly Dictionary<string, string> RoleFilters = new Dictionary<string, string>
        {
            { "admin", "role = 'admin'" },
            { "user", "role = 'user'" }
        };

        private readonly BenchRepository _repository;
        private readonly SystemExecutor _executor;
        private readonly FileStore _fileStore;
        private readonly HtmlRenderer _renderer;

        public BenchService(BenchRepository repository, SystemExecutor executor, FileStore fileStore, HtmlRenderer renderer)
        {
            _repository = repository;
            _executor = executor;
            _fileStore = fileStore;
            _renderer = renderer;
        }

        // Trims and lower-cases a value. Dangerous characters are NOT removed.
        private string Normalize(string raw)
        {
            return raw == null ? "" : raw.Trim().ToLowerInvariant();
        }

        // Second hop in the chain, delegates to Normalize.
        private string PrepareTerm(string raw)
        {
            return Normalize(raw);
        }

        // Builds a WHERE fragment by concatenating the role text.
        private string BuildRoleFilter(string role)
        {
            return "role = '" + role + "'";
        }

        // Chain: Controller -> SearchByNameConcat -> PrepareTerm -> Normalize -> Repository.FindByNameConcat.
        public List<string> SearchByNameConcat(string name) => _repository.FindByNameConcat(PrepareTerm(name));

        public List<string> SearchByNameFormat(string name) => _repository.FindByNameFormat(PrepareTerm(name));

        public List<string> SearchByNameBuilder(string name) => _repository.FindByNameBuilder(Normalize(name));

        public List<string> SearchByNameInterpolated(string name) => _repository.FindByNameInterpolated(PrepareTerm(name));

        public List<string> SearchByNameCommandText(string name) => _repository.FindByNameCommandText(Normalize(name));

        public List<string> SearchByNameStripped(string name) => _repository.FindByNameStripped(Normalize(name));

        public List<string> SearchByNameSafe(string name) => _repository.FindByNameParameterized(PrepareTerm(name));

        // Safe chain: the text is parsed into an int before reaching the repository.
        public List<string> SearchById(string idText) => _repository.FindByIdNumeric(int.Parse(idText.Trim()));

        public List<string> ListSortedUnsafe(string sort) => _repository.ListSortedUnsafe(Normalize(sort));

        public List<string> ListSortedSafe(string sort) => _repository.ListSortedWhitelist(Normalize(sort));

        public List<string> SearchLikeBroken(string term) => _repository.SearchLikeBroken(PrepareTerm(term));

        public List<string> SearchLikeSafe(string term) => _repository.SearchLikeParameterized(PrepareTerm(term));

        // Chain: Controller -> SearchByRole -> BuildRoleFilter -> Repository.FindByWhereClause.
        public List<string> SearchByRole(string role) => _repository.FindByWhereClause(BuildRoleFilter(Normalize(role)));

        // Safe chain: the role only selects a constant fragment from a whitelist map.
        public List<string> SearchByRoleSafe(string role)
        {
            string key = Normalize(role);
            string filter = RoleFilters.TryGetValue(key, out var value) ? value : "role = 'user'";
            return _repository.FindByFixedFilter(filter);
        }

        public List<string> ListAll() => _repository.ListAllConstant();

        public string PingConcat(string host) => _executor.PingConcat(Normalize(host));

        public string PingInterpolated(string host) => _executor.PingInterpolated(PrepareTerm(host));

        public string LookupInline(string host) => _executor.LookupInline(Normalize(host));

        public string PingStripped(string host) => _executor.PingStripped(Normalize(host));

        public string PingValidated(string host) => _executor.PingValidated(Normalize(host));

        public string PingCount(string countText) => _executor.PingCount(int.Parse(countText.Trim()));

        public string ReadCombine(string name) => _fileStore.ReadCombine(PrepareTerm(name));

        public string ReadConcat(string name) => System.Text.Encoding.UTF8.GetString(_fileStore.ReadConcat(Normalize(name)));

        public string ReadStripped(string name) => _fileStore.ReadStripped(Normalize(name));

        public string ReadResolved(string name) => _fileStore.ReadResolved(PrepareTerm(name));

        public string ReadNameOnly(string name) => _fileStore.ReadNameOnly(Normalize(name));

        public string ReadByKey(string key) => _fileStore.ReadByKey(Normalize(key));

        public IActionResult GreetInterpolated(string name) => _renderer.RenderInterpolated(PrepareTerm(name));

        public IActionResult GreetConcat(string name) => _renderer.RenderConcat(Normalize(name));

        public IActionResult GreetStripped(string name) => _renderer.RenderStripped(Normalize(name));

        public IActionResult GreetEncoded(string name) => _renderer.RenderEncoded(PrepareTerm(name));

        public IActionResult GreetWebUtility(string name) => _renderer.RenderWebUtility(Normalize(name));

        public IActionResult Visitor(string numberText) => _renderer.RenderNumber(int.Parse(numberText.Trim()));
    }
}
