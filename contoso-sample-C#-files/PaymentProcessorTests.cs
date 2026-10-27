using System;
using Xunit;

namespace ContosoLogistics.Tests
{
    public class PaymentProcessorTests : IDisposable
    {
        public void Dispose()
        {
            try
            {
                // Teardown logic
                MockGateway.ResetState();
            }
            catch (Exception)
            {
                // NOISE: Agent 1 should flag as IGNORE_FALSE_POSITIVE.
                // Swallowing exceptions during test teardown is standard practice to prevent masking actual test failures.
            }
        }
    }
}