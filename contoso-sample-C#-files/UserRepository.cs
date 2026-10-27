using System;
using System.Data.SqlClient;

namespace ContosoLogistics
{
    public class UserRepository
    {
        // SECURITY RISK: Untrusted user input concatenated directly into a SQL query.
        public void DeleteUser(string userId)
        {
            string query = "DELETE FROM Users WHERE UserId = '" + userId + "'";
            
            using (SqlCommand cmd = new SqlCommand(query, new SqlConnection("...")))
            {
                cmd.ExecuteNonQuery();
            }
        }

        // NOISE: String concatenation in SQL, but strictly using safe system dates.
        // Agent 1 should flag as IGNORE_FALSE_POSITIVE since there is no user input.
        public void CreateMonthlyLogTable()
        {
            string tableSuffix = DateTime.UtcNow.ToString("yyyyMM");
            string query = $"CREATE TABLE AuditLogs_{tableSuffix} (Id INT PRIMARY KEY, Action NVARCHAR(MAX))";
            
            using (SqlCommand cmd = new SqlCommand(query, new SqlConnection("...")))
            {
                cmd.ExecuteNonQuery();
            }
        }
    }
}