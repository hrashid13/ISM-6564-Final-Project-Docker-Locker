# Contoso Logistics Engineering Standards

## SEC-021: Sensitive Data Logging
Sensitive customer personally identifiable information (PII), unmasked social security numbers, and plaintext credit card numbers must never be written to application logs. Mask or tokenize all payment attributes prior to calling ILogger.

## SEC-022: Thread Abort Prohibition
Do not invoke Thread.Abort() in managed code. Thread aborts cause uncatchable ThreadAbortExceptions, corrupt application domain state, and induce deadlocks. Utilize CancellationToken for cooperative task cancellation.

## BUG-016: Async Void Exception Handling
Async void methods must never be used except for top-level UI event handlers. When async void is required, the entire method body must be enclosed in a try-catch block to prevent unhandled exceptions from terminating the process.
