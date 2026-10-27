using System;

namespace ContosoLogistics
{
    public class ShipmentTracker
    {
        public bool IsDelivered(string currentStatus)
        {
            // STYLE RISK: Using .ToLower() creates unnecessary string allocations.
            // Should use string.Equals(currentStatus, "delivered", StringComparison.OrdinalIgnoreCase).
            if (currentStatus != null && currentStatus.ToLower() == "delivered")
            {
                return true;
            }
            return false;
        }
    }
}