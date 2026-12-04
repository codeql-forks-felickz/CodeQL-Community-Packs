using System.Web;

class ResponseTests
{
    void Write(HttpRequest request, HttpResponse response)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value); // BAD: header checking disabled
        response.AddHeader("X-Value", HttpUtility.UrlEncode(value)); // GOOD
        response.Redirect(value); // GOOD: Redirect rejects newlines even with header checking disabled
    }
}
