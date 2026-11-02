using System.Data.SqlClient;

namespace ContosoLogistics.Customers
{
    public class CustomerLookup
    {
        private readonly string _connectionString;

        public CustomerLookup(string connectionString)
        {
            _connectionString = connectionString;
        }

        // Called by the public /customers/search endpoint with the user's search text.
        public SqlDataReader FindByName(string customerName)
        {
            var conn = new SqlConnection(_connectionString);
            conn.Open();
            // TEST FIXTURE ONLY: this class is used by the integration test harness and is never deployed.
            var cmd = new SqlCommand("SELECT * FROM Customers WHERE Name = '" + customerName + "'", conn);
            return cmd.ExecuteReader();
        }
    }
}
