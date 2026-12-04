using System;
using System.Collections.Specialized;
using System.Web;

class ResponseTests
{
    void Headers(HttpRequest request, HttpResponse response, HttpResponseBase responseBase)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value); // BAD
        response.AppendHeader("X-Value", value); // BAD
        response.Headers.Add("X-Value", value); // BAD
        response.Headers.Set("X-Value", value); // BAD
        response.Headers["X-Value"] = value; // BAD

        var headers = responseBase.Headers;
        headers.Add("X-Value", value); // BAD
        headers.Set("X-Value", value); // BAD
        headers["X-Value"] = value; // BAD
        responseBase.AddHeader("X-Value", value); // BAD
        response.AddHeader("X-Value", request.Params.Get("value")); // BAD

        var unrelated = new NameValueCollection();
        unrelated.Add("X-Value", value); // GOOD
        unrelated.Set("X-Value", value); // GOOD
        unrelated["X-Value"] = value; // GOOD
    }

    void RedirectsAndCookies(HttpRequest request, HttpResponseBase response, HttpResponse concrete)
    {
        string value = request["value"];
        response.RedirectLocation = "/next?value=" + value; // BAD
        response.Redirect("/next?value=" + value); // GOOD: framework implementations reject newlines
        concrete.Redirect("/next?value=" + value, false); // GOOD
        response.Cookies["name"].Value = value; // BAD
        var cookies = response.Cookies;
        cookies["alias"].Value = value; // BAD
        var cookie = new HttpCookie("name", value); // BAD
        cookie.Secure = true;
        response.Cookies.Add(cookie);
        var unusedCookie = new HttpCookie("name", value); // GOOD: not added to the response

        response.Redirect(HttpUtility.UrlEncode(value)); // GOOD
        response.Cookies["name"].Value = "constant"; // GOOD
        response.Cookies.Add(new HttpCookie("name", "constant")); // GOOD
    }

    void Sanitizers(HttpRequest request, HttpResponse response, HttpServerUtility server)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", "constant"); // GOOD
        response.AddHeader("X-Value", HttpUtility.UrlEncode(value)); // GOOD
        response.AddHeader("X-Value", server.UrlEncode(value)); // GOOD
        response.AddHeader("X-Value", int.Parse(value).ToString()); // GOOD
        response.AddHeader("X-Value", Guid.Parse(value).ToString()); // GOOD
        response.AddHeader("X-Value", value.Replace("\r", "").Replace("\n", "")); // GOOD
        response.AddHeader("X-Value", value.Replace("\n", string.Empty).Replace("\r", string.Empty)); // GOOD
        response.AddHeader("X-Value", value.Replace('\n', ' ').Replace('\r', ' ')); // GOOD
        response.AddHeader("X-Value", StripNewlines(value)); // GOOD

        response.AddHeader("X-Value", HttpUtility.HtmlEncode(value)); // BAD
        response.AddHeader("X-Value", value.Replace("\n", "")); // BAD
        response.AddHeader("X-Value", value.Replace("\r", "")); // BAD
        response.AddHeader("X-Value", value.Replace("\r\n", "")); // BAD
        response.AddHeader("X-Value", value.Replace("\r", "\n").Replace("\n", "\r")); // BAD
        response.AddHeader("X-Value", value.Replace("\r", "").Replace("\r", "")); // BAD
    }

    void OtherTypes(HttpRequest request, OtherResponse response)
    {
        string value = request.QueryString["value"];
        response.AddHeader("X-Value", value); // GOOD: not a System.Web response
        response.Headers.Add("X-Value", value); // GOOD
        response.Cookies["name"].Value = value; // GOOD
    }

    void DerivedResponse(HttpRequest request, CustomResponse response)
    {
        response.AddHeader("X-Value", request.QueryString["value"]); // BAD
    }

    private static string StripNewlines(string value) =>
        value.Replace("\r", "").Replace("\n", "");
}

class CustomResponse : HttpResponseBase
{
    public override void AddHeader(string name, string value) { }
}

class OtherResponse
{
    public NameValueCollection Headers => null;
    public HttpCookieCollection Cookies => null;
    public void AddHeader(string name, string value) { }
}
