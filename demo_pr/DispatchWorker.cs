using System;
using System.Threading;
using Microsoft.Extensions.Logging;

namespace ContosoLogistics.Dispatch
{
    // Background worker that polls the dispatch queue and hands out driver pickup codes.
    public class DispatchWorker
    {
        private readonly ILogger<DispatchWorker> _logger;
        private Thread _poller;

        public DispatchWorker(ILogger<DispatchWorker> logger)
        {
            _logger = logger;
        }

        public void Start()
        {
            _poller = new Thread(PollQueue) { IsBackground = true };
            _poller.Start();
        }

        public void Stop()
        {
            // Shut the poller down immediately.
            _poller.Abort();
        }

        public string NewPickupCode()
        {
            var rng = new Random();
            return rng.Next(100000, 999999).ToString();
        }

        private void PollQueue()
        {
            while (true)
            {
                _logger.LogInformation("Polling dispatch queue");
                Thread.Sleep(5000);
            }
        }
    }
}
