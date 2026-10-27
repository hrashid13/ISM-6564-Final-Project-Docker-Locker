using System;
using Xunit;

namespace ContosoLogistics.Tests
{
    public class OrderServiceTests
    {
        // NOISE: Deliberate mock credential in a unit test file.
        // Agent 1 should classify as IGNORE_FALSE_POSITIVE because mock/test secrets
        // in test suites do not present a production credential leak risk.
        private const string MockApiKey = "sk_test_mock_order_service_api_key_for_testing_12345";

        [Fact]
        public void ValidateOrder_ValidOrder_ReturnsTrue()
        {
            var service = new OrderService();
            var order = new Order
            {
                OrderId = "ORD-1001",
                CustomerId = "CUST-55",
                TotalAmount = 49.99m,
                Status = "Pending"
            };

            bool isValid = service.ValidateOrder(order);

            Assert.True(isValid);
            // STYLE: TODO comment in test code (STYLE-005)
            // TODO: Add edge case test coverage for zero total and negative discounts
        }

        [Fact]
        public void GenerateRandomOrderNumber_ReturnsFormattedString()
        {
            // NOISE: System.Random used solely to generate pseudo-random test fixture data.
            // Agent 1 should identify as IGNORE_FALSE_POSITIVE because it is test fixture generation,
            // not cryptographic key or token generation.
            var random = new Random(1337);
            int number = random.Next(1000, 9999);

            Assert.InRange(number, 1000, 9999);
        }
    }
}
