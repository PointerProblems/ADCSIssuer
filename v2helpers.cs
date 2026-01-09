using System;
using System.Globalization;
using System.Text.RegularExpressions;

namespace AdcsV2
{
    public static class GoDuration
    {
        private static readonly Regex Rx = new(@"(?<value>[-+]?\d+(?:\.\d+)?)(?<unit>ns|us|µs|ms|s|m|h)", RegexOptions.Compiled);

        public static TimeSpan Parse(string input)
        {
            if (string.IsNullOrWhiteSpace(input)) return TimeSpan.Zero;
            
            double totalSeconds = 0;
            foreach (Match m in Rx.Matches(input))
            {
                var val = double.Parse(m.Groups["value"].Value, CultureInfo.InvariantCulture);
                totalSeconds += m.Groups["unit"].Value switch
                {
                    "h" => val * 3600,
                    "m" => val * 60,
                    "s" => val,
                    _ => 0
                };
            }
            return TimeSpan.FromSeconds(totalSeconds);
        }
    }
}