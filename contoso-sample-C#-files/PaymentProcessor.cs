using System;
using System.Security.Cryptography;
using System.Text;
using System.Threading.Tasks;

namespace ContosoLogistics
{
    public class PaymentRequest
    {
        public string TransactionId { get; set; }
        public decimal Amount { get; set; }
        public string Currency { get; set; }
    }

    public class PaymentProcessor
    {
        // SECURITY RISK: Hardcoded Live Production Secret (SEC-001)
        // Production secret key committed in source code.
        private const string ProductionGatewayKey = "sk_live_contoso_prod_payment_gateway_secret_998877";

        // SECURITY RISK: Weak Hashing Algorithm (SEC-003)
        // MD5 is broken and cryptographically insecure for signatures or integrity checks.
        public string HashTransactionSignature(string transactionData)
        {
            using (var md5 = MD5.Create())
            {
                byte[] inputBytes = Encoding.UTF8.GetBytes(transactionData);
                byte[] hashBytes = md5.ComputeHash(inputBytes);
                return Convert.ToHexString(hashBytes);
            }
        }

        // SECURITY RISK: Insecure Random Number Generator (SEC-004)
        // System.Random is predictable and must not be used for security-sensitive tokens.
        public string GenerateTransactionToken()
        {
            var random = new Random();
            int tokenNum = random.Next(100000, 999999);
            return "TXN-" + tokenNum.ToString();
        }

        // BUG RISK: Blocking on Async Code (BUG-003)
        // .Result can cause thread starvation and deadlocks in sync-over-async execution.
        public bool ExecutePayment(PaymentRequest request)
        {
            // STYLE RISK: Empty If Statement (STYLE-002)
            if (request.Amount <= 0)
            {
            }

            var task = CallPaymentGatewayAsync(request);
            var response = task.Result; // Blocking wait
            return response;
        }

        private async Task<bool> CallPaymentGatewayAsync(PaymentRequest request)
        {
            await Task.Delay(50);
            return request.Amount > 0;
        }
    }
}
