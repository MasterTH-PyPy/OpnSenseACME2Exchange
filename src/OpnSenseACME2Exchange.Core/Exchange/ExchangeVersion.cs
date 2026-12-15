using System.Text.RegularExpressions;

namespace OpnSenseACME2Exchange.Core.Exchange;

/// <summary>Exchange-Versionsangaben aus dem AD ("Version 15.2 (Build 32956.4)") bzw. aus AdminDisplayVersion.</summary>
public static class ExchangeVersion
{
    private static readonly Regex Pattern = new(@"Version\s+(\d+)\.(\d+)\s*\(Build\s+(\d+)\.(\d+)\)", RegexOptions.IgnoreCase | RegexOptions.Compiled);

    /// <summary>Build von Exchange SE CU1 (15.2.2956): ab hier sind ECC-Zertifikate ohne Registry-Schalter aktiv.</summary>
    public const int SeCu1Build = 2956;

    /// <summary>Liefert (Major, Minor, Build). Das AD-Attribut serialNumber zählt den Build mit +30000 – wird normalisiert.</summary>
    public static (int Major, int Minor, int Build)? Parse(string? text)
    {
        if (string.IsNullOrWhiteSpace(text)) return null;
        var m = Pattern.Match(text);
        if (!m.Success) return null;
        var build = int.Parse(m.Groups[3].Value);
        if (build >= 30000) build -= 30000;
        return (int.Parse(m.Groups[1].Value), int.Parse(m.Groups[2].Value), build);
    }

    /// <summary>true, wenn der Server ECC-Zertifikate ohne zusätzliche Konfiguration nutzt (Exchange SE CU1 oder neuer).</summary>
    public static bool SupportsEccByDefault(string? version)
    {
        var v = Parse(version);
        if (v == null) return false; // unbekannt -> vorsichtig
        var (major, minor, build) = v.Value;
        return major > 15 || (major == 15 && (minor > 2 || (minor == 2 && build >= SeCu1Build)));
    }
}

/// <summary>Welches Zertifikat ist auf einem Server wirklich für einen Dienst aktiv?</summary>
public static class ActiveCertificate
{
    /// <summary>
    /// Exchange setzt das Dienstkennzeichen (z.B. W = IIS) oft bei mehreren Zertifikaten (typisch: selbstsigniertes + echtes),
    /// gebunden ist aber nur eines. Reihenfolge der Bestimmung:
    /// 1. was IIS per TLS tatsächlich ausliefert (wenn bekannt und im Store),
    /// 2. ein Zertifikat mit dem Kennzeichen, das den Hostnamen abdeckt und nicht selbstsigniert ist,
    /// 3. irgendeines mit dem Kennzeichen – jeweils das am längsten gültige.
    /// </summary>
    public static ExchangeCertInfo? Find(IReadOnlyList<ExchangeCertInfo> installed, string service, string? hostname,
        string? presentedThumbprint, string? exceptThumbprint = null)
    {
        var candidates = installed
            .Where(c => exceptThumbprint == null || !c.Thumbprint.Equals(exceptThumbprint, StringComparison.OrdinalIgnoreCase))
            .ToList();

        if (!string.IsNullOrWhiteSpace(presentedThumbprint) && service.Equals("IIS", StringComparison.OrdinalIgnoreCase))
        {
            var presented = candidates.FirstOrDefault(c => c.Thumbprint.Equals(presentedThumbprint, StringComparison.OrdinalIgnoreCase));
            if (presented != null) return presented;
        }

        var flagged = candidates.Where(c => c.HasService(service)).ToList();
        return flagged
            .OrderByDescending(c => !string.IsNullOrWhiteSpace(hostname) && c.Covers(hostname))
            .ThenByDescending(c => !c.IsSelfSigned)
            .ThenByDescending(c => c.NotAfter)
            .FirstOrDefault();
    }

    /// <summary>Hinweistext, wenn Get-ExchangeCertificate nichts liefert (auf einem Exchange-Server ist das nie normal).</summary>
    public const string EmptyListHint =
        "Get-ExchangeCertificate lieferte keine Zertifikate – auf einem Exchange-Server ist immer mindestens das Auth-/selbstsignierte Zertifikat vorhanden. " +
        "Häufigste Ursache: abgelaufenes Exchange-Auth-Zertifikat bei aktiver Signierung der PowerShell-Serialisierung " +
        "(prüfen: Get-AuthConfig, CurrentCertificateThumbprint; erneuern lt. Microsoft 'Maintain the Exchange Server Auth Certificate'). " +
        "Zur Sicherheit wird auf diesem Server nichts geändert.";
}
