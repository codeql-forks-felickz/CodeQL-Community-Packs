using System.Web.UI;

namespace DiagnosticsTests
{
    public class TracePage : Page
    {
        public void Configure(bool enabled)
        {
            Trace.IsEnabled = true; // BAD
            Trace.IsEnabled = Request["trace"] == "true"; // BAD
            Trace.IsEnabled = enabled; // BAD
            Trace.IsEnabled = false; // GOOD
            Trace.IsEnabled = Request.IsLocal; // GOOD

            if (Request.IsLocal)
                Trace.IsEnabled = true; // GOOD
            if (Request.IsLocal && enabled)
                Trace.IsEnabled = true; // GOOD
            if (!Request.IsLocal)
                Trace.IsEnabled = true; // BAD
        }
    }

    public class OtherSettings
    {
        public bool IsLocal => true;
    }

    public class UnrelatedLocalCheck : Page
    {
        public void Configure(OtherSettings settings)
        {
            if (settings.IsLocal)
                Trace.IsEnabled = true; // BAD
        }
    }

    public class OtherTraceContext
    {
        public bool IsEnabled { get; set; }
    }

    public class UnrelatedTrace
    {
        public void Configure(OtherTraceContext trace)
        {
            trace.IsEnabled = true; // GOOD
        }
    }
}
