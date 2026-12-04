using System.Web;
using System.Web.Configuration;

class ResponseTests
{
    void Write(HttpRequest request, HttpResponse response, HttpRuntimeSection settings)
    {
        settings.EnableHeaderChecking = false;
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value); // BAD: header checking disabled
    }
}
