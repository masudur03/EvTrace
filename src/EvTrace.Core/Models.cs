namespace EvTrace.Core;

/// <summary>One name/value pair taken from an event. Names repeat when the event repeats them.</summary>
public sealed record EventField(string Name, string Value)
{
    /// <summary>Marks the few fields that EvTrace adds, so that they are not mistaken for the record.</summary>
    public string Origin => Name.StartsWith("EvTrace/", StringComparison.Ordinal) ? "Added by EvTrace" : Name.StartsWith("Hashes/", StringComparison.Ordinal) || Name.StartsWith("Hash/", StringComparison.Ordinal) ? "Split by EvTrace" : "";
}

/// <summary>What an <see cref="IEventSource"/> hands over: the untouched XML, or the reason a record could not be read.</summary>
public readonly record struct RawEvent(string? Xml, string? Error);

/// <summary>A normalized event. <see cref="Xml"/> is always the source text, never a rewrite of it.</summary>
public sealed class ParsedEvent
{
    public required string Xml { get; init; }
    public required IReadOnlyList<EventField> Fields { get; init; }
    public int EventId { get; init; } = -1;
    public string RecordId { get; init; } = "";
    public string Provider { get; init; } = "";
    public string Channel { get; init; } = "";
    public string Computer { get; init; } = "";
    /// <summary>UTC ticks at 100 ns resolution, or null when the record has no usable timestamp.</summary>
    public long? UtcTicks { get; init; }
    public string Preview { get; init; } = "";
    /// <summary>Set when the XML could not be parsed. The record is still kept and searchable.</summary>
    public string? ParseError { get; init; }
}

public enum EvidenceStatus { Complete = 1, CompleteWithErrors = 2 }

public sealed record EvidenceItem(
    long Id, string Path, string Name, long Size, string Sha256, DateTime ImportedUtc,
    EvidenceStatus Status, long Events, long ParseErrors, long ReadErrors, long? FirstTicks, long? LastTicks, string Notes)
{
    public string FirstUtc => TimeText.Format(FirstTicks);
    public string LastUtc => TimeText.Format(LastTicks);
    public string SizeText => Size >= 1 << 20 ? $"{Size / 1048576.0:0.0} MB" : $"{Size / 1024.0:0.0} KB";
    public string StatusText => Status == EvidenceStatus.Complete ? "Indexed" : $"Indexed with problems ({ParseErrors} unparsed, {ReadErrors} unreadable)";
}

/// <summary>A light result row. XML and fields are loaded only when the event is opened.</summary>
public sealed class EventRow : System.ComponentModel.INotifyPropertyChanged
{
    public event System.ComponentModel.PropertyChangedEventHandler? PropertyChanged;
    void Raise(string n) => PropertyChanged?.Invoke(this, new(n));
    public long Key { get; init; }
    public long EvidenceId { get; init; }
    public int Id { get; init; }
    public string RecordId { get; init; } = "";
    public long? Ticks { get; init; }
    public string Provider { get; init; } = "";
    public string Channel { get; init; } = "";
    public string Computer { get; init; } = "";
    public string Preview { get; init; } = "";
    public string Source { get; init; } = "";
    public string SourcePath { get; init; } = "";
    public string Utc => TimeText.Format(Ticks);
    /// <summary>Time in the zone the analyst chose for display. Exports always use <see cref="Utc"/>.</summary>
    public string Time => TimeText.Display(Ticks);
    public string Description => EventCatalog.Describe(Provider, Id);

    string? _data;
    /// <summary>Supplies the log data when a row is first shown.</summary>
    public Func<EventRow, string>? Read { get; set; }
    /// <summary>Field names and values from the record itself, the most useful first. Empty values and lone dashes are left out.</summary>
    public string Data => _data ??= Read?.Invoke(this) ?? Preview;

    string? _what;
    /// <summary>Supplies the sentence when a row is first shown, so that opening a large result stays quick.</summary>
    public Func<EventRow, string>? Explain { get; set; }
    /// <summary>EvTrace's own sentence about the event. It is not part of the record.</summary>
    public string What => _what ??= Explain?.Invoke(this) ?? "";

    FindingStatus? _flag;
    /// <summary>Strongest status among the findings that use this event.</summary>
    public FindingStatus? Flag { get => _flag; set { if (_flag == value) return; _flag = value; Raise(nameof(Flag)); Raise(nameof(FlagText)); } }
    public string FlagText => Flag is { } f ? "In findings: " + Finding.Name(f) : "";

    /// <summary>Values for analyst-added columns, keyed by a generated name and never by evidence text.</summary>
    public Dictionary<string, string> Extra { get; } = [];
}

public sealed class EventDetail
{
    public required EventRow Row { get; init; }
    public required string Xml { get; init; }
    public required IReadOnlyList<EventField> Fields { get; init; }
    public string? ParseError { get; init; }

    /// <summary>First value of a field, or an empty string.</summary>
    public string Get(string name)
    {
        foreach (var f in Fields) if (string.Equals(f.Name, name, StringComparison.OrdinalIgnoreCase)) return f.Value;
        return "";
    }
}

public static class TimeText
{
    /// <summary>Zone for display and typed times. UTC unless the analyst changes it.</summary>
    public static TimeZoneInfo Zone { get; set; } = TimeZoneInfo.Utc;
    public static bool IsUtc => Zone.Equals(TimeZoneInfo.Utc);
    static DateTime InZone(long ticks) => TimeZoneInfo.ConvertTimeFromUtc(new DateTime(ticks, DateTimeKind.Utc), Zone);
    public static string Display(long? ticks, string format = "yyyy-MM-dd HH:mm:ss.fff") => ticks is long t ? InZone(t).ToString(format, System.Globalization.CultureInfo.InvariantCulture) : "";
    /// <summary>"UTC", or the local offset at that moment, which daylight saving can change.</summary>
    public static string ZoneName(long? at = null)
    {
        if (IsUtc) return "UTC";
        var o = Zone.GetUtcOffset(at is long t ? new DateTime(t, DateTimeKind.Utc) : DateTime.UtcNow);
        return $"UTC{(o < TimeSpan.Zero ? "-" : "+")}{o:hh\\:mm}";
    }

    /// <summary>Full 100 ns precision, always UTC.</summary>
    public static string Format(long? ticks) =>
        ticks is long t ? new DateTime(t, DateTimeKind.Utc).ToString("yyyy-MM-dd HH:mm:ss.fffffff", System.Globalization.CultureInfo.InvariantCulture) : "";

    /// <summary>Unambiguous UTC text for storing a bound, and the way back.</summary>
    public static string UtcText(long? ticks) => ticks is long t ? new DateTime(t, DateTimeKind.Utc).ToString("yyyy-MM-dd HH:mm:ss.FFFFFFF", System.Globalization.CultureInfo.InvariantCulture) : "";
    public static long? Utc(string text) => DateTime.TryParseExact(text, Formats, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d) ? d.Ticks : null;

    static readonly string[] Formats =
    [
        "yyyy-MM-dd", "yyyy-MM-dd HH:mm", "yyyy-MM-dd HH:mm:ss", "yyyy-MM-dd HH:mm:ss.FFFFFFF",
        "yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'"
    ];

    /// <summary>Parses an analyst-entered UTC bound. Blank means no bound.</summary>
    public static long? ParseBound(string? text)
    {
        text = text?.Trim();
        if (string.IsNullOrEmpty(text)) return null;
        if (DateTime.TryParseExact(text, Formats, System.Globalization.CultureInfo.InvariantCulture, System.Globalization.DateTimeStyles.None, out var d))
        {
            if (IsUtc) return d.Ticks;
            if (Zone.IsInvalidTime(d)) throw new FormatException("That local time does not exist, because the clocks moved forward over it.");
            return TimeZoneInfo.ConvertTimeToUtc(d, Zone).Ticks;
        }
        throw new FormatException("Enter the time as YYYY-MM-DD or YYYY-MM-DD HH:mm:ss. Leave blank for no bound.");
    }
}
