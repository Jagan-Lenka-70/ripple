using System.Data.SqlClient;
using System.Runtime.Serialization.Formatters.Binary;
using System.IO;

namespace Bank.Reports
{
    public class ReportsController
    {
        public SqlDataReader ByBranch(SqlConnection connection, string branch)
        {
            var command = new SqlCommand($"SELECT id, total FROM reports WHERE branch = '{branch}'", connection);
            return command.ExecuteReader();
        }

        public SqlDataReader ByBranchSafe(SqlConnection connection, string branch)
        {
            var command = new SqlCommand("SELECT id, total FROM reports WHERE branch = @branch", connection);
            command.Parameters.AddWithValue("@branch", branch);
            return command.ExecuteReader();
        }

        public object Restore(Stream saved)
        {
            return new BinaryFormatter().Deserialize(saved);
        }
    }
}
