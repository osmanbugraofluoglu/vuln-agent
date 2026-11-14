using System;
using System.Collections.Generic;
using System.Text;
using Microsoft.Data.SqlClient;

namespace Bench.Repositories
{
    public class BenchRepository
    {
        private const string Table = "users";
        private static readonly HashSet<string> Sortable = new HashSet<string> { "username", "email", "created_at" };
        private readonly string _connectionString;

        public BenchRepository(string connectionString)
        {
            _connectionString = connectionString;
        }

        // Opens a new connection.
        private SqlConnection Open()
        {
            var conn = new SqlConnection(_connectionString);
            conn.Open();
            return conn;
        }

        // Reads the first column of every row.
        private List<string> Collect(SqlCommand cmd)
        {
            var rows = new List<string>();
            using var reader = cmd.ExecuteReader();
            while (reader.Read())
            {
                rows.Add(reader.GetString(0));
            }
            return rows;
        }

        // Sink for the + concatenation flow. Vulnerable twin of FindByNameParameterized.
        public List<string> FindByNameConcat(string name)
        {
            using var conn = Open();
            using var cmd = new SqlCommand("SELECT username FROM users WHERE username = '" + name + "'", conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Sink for the string.Format flow.
        public List<string> FindByNameFormat(string name)
        {
            using var conn = Open();
            string sql = string.Format("SELECT username FROM users WHERE username = '{0}'", name);
            using var cmd = new SqlCommand(sql, conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Sink for the StringBuilder flow.
        public List<string> FindByNameBuilder(string name)
        {
            using var conn = Open();
            var sb = new StringBuilder("SELECT username FROM users WHERE username = '");
            sb.Append(name).Append('\'');
            using var cmd = new SqlCommand(sb.ToString(), conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Sink for the interpolated string flow.
        public List<string> FindByNameInterpolated(string name)
        {
            using var conn = Open();
            using var cmd = new SqlCommand($"SELECT username FROM users WHERE username = '{name}'", conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Sink for the cmd.CommandText assignment flow.
        public List<string> FindByNameCommandText(string name)
        {
            using var conn = Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT username FROM users WHERE username = '" + name + "'"; // VULN CWE-89
            return Collect(cmd);
        }

        // Insufficient sanitization: removing single quotes does not make the query safe. Still vulnerable.
        public List<string> FindByNameStripped(string name)
        {
            using var conn = Open();
            string cleaned = name.Replace("'", "");
            using var cmd = new SqlCommand($"SELECT username FROM users WHERE username = '{cleaned}'", conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Safe twin: bound parameter.
        public List<string> FindByNameParameterized(string name)
        {
            using var conn = Open();
            using var cmd = new SqlCommand("SELECT username FROM users WHERE username = @name", conn);
            cmd.Parameters.AddWithValue("@name", name); // SAFE
            return Collect(cmd);
        }

        // Safe twin: the id is already an int, so interpolation cannot carry SQL text.
        public List<string> FindByIdNumeric(int id)
        {
            using var conn = Open();
            using var cmd = new SqlCommand($"SELECT username FROM users WHERE id = {id}", conn); // SAFE
            return Collect(cmd);
        }

        // ORDER BY with the raw column text.
        public List<string> ListSortedUnsafe(string column)
        {
            using var conn = Open();
            using var cmd = new SqlCommand($"SELECT username FROM users ORDER BY {column}", conn); // VULN CWE-89
            return Collect(cmd);
        }

        // Safe twin: whitelisted column.
        public List<string> ListSortedWhitelist(string column)
        {
            using var conn = Open();
            string col = Sortable.Contains(column) ? column : "username";
            using var cmd = new SqlCommand("SELECT username FROM users ORDER BY " + col, conn); // SAFE
            return Collect(cmd);
        }

        // Deceptive: a parameter exists (@limit) but the LIKE term is concatenated into the text.
        public List<string> SearchLikeBroken(string term)
        {
            using var conn = Open();
            using var cmd = new SqlCommand("SELECT TOP (@limit) username FROM users WHERE username LIKE '%" + term + "%'", conn); // VULN CWE-89
            cmd.Parameters.AddWithValue("@limit", 50);
            return Collect(cmd);
        }

        // Safe twin: wildcards are added to the bound value.
        public List<string> SearchLikeParameterized(string term)
        {
            using var conn = Open();
            using var cmd = new SqlCommand("SELECT TOP (@limit) username FROM users WHERE username LIKE @term", conn);
            cmd.Parameters.AddWithValue("@limit", 50);
            cmd.Parameters.AddWithValue("@term", "%" + term + "%"); // SAFE
            return Collect(cmd);
        }

        // The caller supplies a whole WHERE fragment built from user input.
        public List<string> FindByWhereClause(string whereClause)
        {
            using var conn = Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT username FROM users WHERE " + whereClause; // VULN CWE-89
            return Collect(cmd);
        }

        // Safe twin: the service only passes fixed fragments chosen from a whitelist map.
        public List<string> FindByFixedFilter(string fixedFilter)
        {
            using var conn = Open();
            using var cmd = conn.CreateCommand();
            cmd.CommandText = "SELECT username FROM users WHERE " + fixedFilter; // SAFE
            return Collect(cmd);
        }

        // Safe: only constants are concatenated.
        public List<string> ListAllConstant()
        {
            using var conn = Open();
            using var cmd = new SqlCommand("SELECT username FROM " + Table, conn); // SAFE
            return Collect(cmd);
        }
    }
}
