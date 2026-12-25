using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Runtime.Versioning;
using EvTrace.Core;

namespace EvTrace.Windows;

/// <summary>Reads EVTX files through the Windows Event Log API. The path is passed literally; wildcards have no meaning here.</summary>
[SupportedOSPlatform("windows")]
public sealed class EvtxSource : IEventSource
{
    const int MaxConsecutiveErrors = 100;
    public bool CanRead(string path) => Path.GetExtension(path).Equals(".evtx", StringComparison.OrdinalIgnoreCase);

    public IEnumerable<RawEvent> Read(string path, CancellationToken cancel)
    {
        using var reader = new EventLogReader(new EventLogQuery(path, PathType.FilePath)) { BatchSize = 256 };
        int errors = 0;
        while (true)
        {
            cancel.ThrowIfCancellationRequested();
            string? xml = null, error = null;
            try
            {
                using var record = reader.ReadEvent();
                if (record is null) yield break;
                try { xml = record.ToXml(); } catch (EventLogException ex) { error = $"Record {record.RecordId}: {ex.Message}"; }
            }
            catch (EventLogException ex)
            {
                // Before any success this means the file itself is unusable; let the caller report that.
                if (++errors >= MaxConsecutiveErrors) throw new IOException($"{MaxConsecutiveErrors} read errors in a row. Last error: {ex.Message}", ex);
                error = ex.Message;
            }
            if (xml is not null) errors = 0;
            yield return new(xml, error);
        }
    }
}
