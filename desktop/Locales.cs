using System.Globalization;

namespace Kitepon.LoginBilling.Desktop;

/// <summary>The one of the 43 locales for a BCP-47 tag or an Accept-Language value (vectors/locales.json): by q, then by place; "en" when none.</summary>
internal static class Locales
{
    internal static string Match(string? value)
    {
        var entries = new List<(string Tag, double Q)>();
        foreach (var entry in (value ?? "").Split(','))
        {
            var parts = entry.Split(';').Select(p => p.Trim()).ToArray();
            var q = 1.0;
            foreach (var p in parts.Skip(1))
            {
                var kv = p.Split('=', 2).Select(x => x.Trim()).ToArray();
                if (kv.Length == 2 && kv[0].Equals("q", StringComparison.OrdinalIgnoreCase))
                    q = System.Text.RegularExpressions.Regex.IsMatch(kv[1], @"\A(0(\.[0-9]{0,3})?|1(\.0{0,3})?)\z") ? double.Parse(kv[1], CultureInfo.InvariantCulture) : 0;
            }
            if (q > 0) entries.Add((parts[0], q));
        }
        // OrderByDescending keeps the order of equal weights
        return entries.OrderByDescending(e => e.Q).Select(e => Of(e.Tag)).FirstOrDefault(id => id != null) ?? "en";
    }

    private static string? Of(string tag)
    {
        var sub = tag.Split('@', '.')[0].Replace('_', '-').ToLowerInvariant().Split('-');
        string? script = null, region = null;
        foreach (var s in sub.Skip(1))
        {
            if (s.Length == 1) break;
            if (script == null && s.Length == 4 && s.All(char.IsAsciiLetter)) script = s;
            if (region == null && (s.Length == 2 && s.All(char.IsAsciiLetter) || s.Length == 3 && s.All(char.IsAsciiDigit))) region = s;
        }
        return sub[0] switch
        {
            "zh" => script != "hans" && (script == "hant" || region is "tw" or "hk" or "mo") ? "zh-Hant" : "zh-Hans",
            "fr" => region == "ca" ? "fr-CA" : "fr",
            "es" => region != null && region != "es" ? "es-419" : "es",
            "pt" => region != null && region != "br" ? "pt-PT" : "pt-BR",
            "no" or "nn" => "nb",
            "in" => "id",
            var lang => GeneratedWords.LocaleIds.Contains(lang) ? lang : null,
        };
    }
}
