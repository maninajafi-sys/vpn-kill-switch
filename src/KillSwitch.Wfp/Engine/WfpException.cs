namespace KillSwitch.Wfp.Engine;

public class WfpException : Exception
{
    public WfpException(string operation, uint errorCode)
        : base($"WFP operation '{operation}' failed with 0x{errorCode:X8}.")
    {
        Operation = operation;
        ErrorCode = errorCode;
    }

    public string Operation { get; }
    public uint ErrorCode { get; }
}

public sealed class PolicyValidationException(string message) : Exception(message);

public sealed class VerificationFailedException(string message) : Exception(message);
