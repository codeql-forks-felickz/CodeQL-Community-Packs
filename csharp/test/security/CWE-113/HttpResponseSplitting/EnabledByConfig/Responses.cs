using System.Web;
using System.Web.Configuration;

class ResponseTests
{
    void Write(HttpRequest request, HttpResponse response, HttpRuntimeSection settings)
    {
        settings.EnableHeaderChecking = true;
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value); // BAD: still reported without a disabled-checking note
    }
}
