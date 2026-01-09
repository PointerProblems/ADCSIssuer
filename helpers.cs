using System;
using System.Globalization;
using System.Text.RegularExpressions;

namespace Adcs
{
    public static class GoDuration
    {
        private static readonly Regex Rx = new(
            @"(?<value>[-+]?\d+(?:\.\d+)?)(?<unit>ns|us|µs|ms|s|m|h)",
            RegexOptions.Compiled | RegexOptions.CultureInvariant);

        public static TimeSpan Parse(string input)
        {
            if (string.IsNullOrWhiteSpace(input))
                throw new FormatException("Duration is empty.");

            double totalSeconds = 0;
            var matches = Rx.Matches(input);

            if (matches.Count == 0)
                throw new FormatException($"Invalid duration: {input}");

            foreach (Match m in matches)
            {
                var value = double.Parse(m.Groups["value"].Value, CultureInfo.InvariantCulture);
                var unit = m.Groups["unit"].Value;

                totalSeconds += unit switch
                {
                    "h"  => value * 3600,
                    "m"  => value * 60,
                    "s"  => value,
                    "ms" => value / 1000.0,
                    "us" or "µs" => value / 1_000_000.0,
                    "ns" => value / 1_000_000_000.0,
                    _ => throw new FormatException($"Unknown unit: {unit}")
                };
            }

            return TimeSpan.FromSeconds(totalSeconds);
        }

        public static TimeSpan GetInterval(string? specValue, string def)
        {
            var interval = Parse(def);
            if (!string.IsNullOrWhiteSpace(specValue))
            {
                try { interval = Parse(specValue); }
                catch { /* match your Go behavior: keep default */ }
            }
            return interval;
        }
    }
}
