using System.ComponentModel;
using System.Security.Principal;

namespace Watchtower;

/// <summary>
/// Opt-in metadata for TCP/UDP send and receive events. ETW reports transport
/// operations, which can combine several packets or omit offloaded activity.
/// </summary>
public sealed class TransferSensor : IDisposable
{
    private const string Name = "Transfer catalog";
    private const string Permission = "Administrator access required for Windows network tracing.";
    private readonly object gate = new();
    private TransferSession? session;
    private bool disposed;
    private long retryAt;
    private Health? failure;

    public TransferSnapshot Poll(bool enabled)
    {
        lock (gate)
        {
            ObjectDisposedException.ThrowIf(disposed, this);
            if (!enabled)
            {
                failure = null;
                retryAt = 0;
                return new([], Stop() ?? new Health(Name, "off", "Optional TCP/UDP transfer metadata is off."));
            }
            if (failure != null && Environment.TickCount64 < retryAt)
                return new([], failure);

            try
            {
                if (session == null)
                {
                    using var identity = WindowsIdentity.GetCurrent();
                    if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
                        return Failed(Permission, true);
                    session = new TransferSession();
                    AppDomain.CurrentDomain.ProcessExit += OnExit;
                }

                var (lost, buffers) = session.Statistics();
                var rows = session.Buffer.Drain(out long skipped);
                var health = lost == 0 && buffers == 0 && skipped == 0
                    ? new Health(Name, "ok", "TCP/UDP over IPv4 and IPv6. Grouped transfer metadata only.")
                    : new Health(Name, "limited", $"Session losses · ETW {lost:N0} events, {buffers:N0} buffers, {skipped:N0} events omitted by app.");
                failure = null;
                return new(rows, health);
            }
            catch (Exception ex)
            {
                var stopError = Stop();
                if (stopError != null) return Failed(stopError.Detail, false);
                return ex switch
                {
                    UnauthorizedAccessException or Win32Exception { NativeErrorCode: 5 or 1314 } => Failed(Permission, true),
                    Win32Exception { NativeErrorCode: 183 } => Failed($"{TransferSession.Name} already exists. Close the other monitor or restart Windows.", false),
                    Win32Exception { NativeErrorCode: 1450 } => Failed("Windows has no free ETW system logger slots.", false),
                    _ => Failed($"ETW unavailable. {ex.GetBaseException().Message}", false)
                };
            }
        }
    }

    private TransferSnapshot Failed(string detail, bool permission)
    {
        retryAt = permission ? long.MaxValue : Environment.TickCount64 + 60_000;
        failure = permission ? new Health(Name, "limited", detail)
                             : new Health(Name, "error", detail + " Retrying in one minute.");
        return new([], failure);
    }

    private Health? Stop()
    {
        if (session == null) return null;
        try
        {
            session.Dispose();
            session = null;
            AppDomain.CurrentDomain.ProcessExit -= OnExit;
            return null;
        }
        catch (Exception ex)
        {
            return new(Name, "error", $"Could not confirm {TransferSession.Name} stopped. {ex.Message}");
        }
    }

    private void OnExit(object? sender, EventArgs e) => Dispose();

    public void Dispose()
    {
        lock (gate)
        {
            disposed = true;
            Stop();
        }
    }
}
