using System;
using System.Diagnostics;
using System.IO;

namespace ContosoLogistics
{
    public class Order
    {
        public string OrderId { get; set; }
        public string CustomerId { get; set; }
        public decimal TotalAmount { get; set; }
        public string Status { get; set; }
    }

    public class OrderService
    {
        // SECURITY RISK: Command Injection (SEC-005)
        // Untrusted orderId passed directly into Process.Start without sanitization.
        public void GenerateInvoicePdf(string orderId)
        {
            var process = new Process();
            process.StartInfo.FileName = "generate_invoice.exe";
            process.StartInfo.Arguments = "--order-id " + orderId;
            Process.Start(process.StartInfo.FileName, process.StartInfo.Arguments);
        }

        // BUG RISK: Unclosed FileStream (BUG-007)
        // FileStream created without a using statement or Dispose() call, causing potential resource leak.
        public void SaveReceiptToFile(string orderId, string receiptContent)
        {
            FileStream stream = new FileStream($"receipt_{orderId}.txt", FileMode.OpenOrCreate);
            byte[] bytes = System.Text.Encoding.UTF8.GetBytes(receiptContent);
            stream.Write(bytes, 0, bytes.Length);
            // stream is never closed or disposed
        }

        // BUG RISK: Generic Exception Swallowing (BUG-006)
        // Catching base Exception in core domain logic hides genuine failures.
        public bool UpdateOrderStatus(Order order, string newStatus)
        {
            try
            {
                if (order == null || string.IsNullOrWhiteSpace(newStatus))
                {
                    return false;
                }
                order.Status = newStatus;
                return true;
            }
            catch (Exception)
            {
                // Swallowing error in domain service without logging or rethrowing
                return false;
            }
        }

        // CLEAN CODE: Safe method with proper input validation and no security risks.
        public bool ValidateOrder(Order order)
        {
            if (order == null)
            {
                return false;
            }
            return !string.IsNullOrEmpty(order.OrderId) && order.TotalAmount > 0;
        }
    }
}
