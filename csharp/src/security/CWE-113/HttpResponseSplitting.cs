using System.Web;

class ResponseHeaders
{
    void Bad(HttpRequest request, HttpResponse response)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value);
    }

    void Good(HttpRequest request, HttpResponse response)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value.Replace("\r", "").Replace("\n", ""));
    }
}
