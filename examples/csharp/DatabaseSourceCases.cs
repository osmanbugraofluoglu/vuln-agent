using System;
using System.Collections.Generic;
using System.Data;
using System.Data.SqlClient;
using System.Diagnostics;

/*
 * Veritabanından okunan metin kaynaktır (ikinci dereceden enjeksiyon). Ortam değişkeni de kaynak.
 */
public class DatabaseSourceCases
{
    public void Ordinal(SqlConnection con, SqlCommand cmd)
    {
        using (SqlDataReader dr = cmd.ExecuteReader())
        {
            string name = dr.GetString(1);
            var next = new SqlCommand("DELETE FROM t WHERE n = '" + name + "'", con); // VULN CWE-89
        }
    }

    public void Indexer(SqlConnection con, IDataReader dr)
    {
        var next = new SqlCommand("DELETE FROM t WHERE n = '" + dr["name"] + "'", con); // VULN CWE-89
    }

    public void Inferred(SqlCommand cmd)
    {
        var dr = cmd.ExecuteReader();
        string data = dr["cmd"].ToString();
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void Env()
    {
        string data = Environment.GetEnvironmentVariable("TOOL");
        Process.Start("/bin/sh", "-c " + data); // VULN CWE-78
    }

    public void Number(SqlConnection con, SqlDataReader dr)
    {
        int id = dr.GetInt32(0);
        var next = new SqlCommand("DELETE FROM t WHERE id = " + id, con); // SAFE
    }

    public void Parameterized(SqlConnection con, SqlDataReader dr)
    {
        var next = new SqlCommand("DELETE FROM t WHERE n = @n", con); // SAFE
        next.Parameters.AddWithValue("@n", dr.GetString(1));
    }

    public void Overwritten(SqlConnection con, SqlDataReader dr)
    {
        string name = dr.GetString(1);
        name = "fixed";
        var next = new SqlCommand("DELETE FROM t WHERE n = '" + name + "'", con); // SAFE
    }

    public void OtherIndexer(SqlConnection con)
    {
        var table = new Dictionary<string, string> { ["name"] = "fixed" };
        var next = new SqlCommand("DELETE FROM t WHERE n = '" + table["name"] + "'", con); // SAFE
    }
}
