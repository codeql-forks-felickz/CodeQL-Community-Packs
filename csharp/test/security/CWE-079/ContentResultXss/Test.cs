using System.Net;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Mvc;

namespace Xss.Server.Controllers
{
    [ApiController]
    [Route("[controller]")]
    public class SearchController : ControllerBase
    {
        // Default content type is `text/plain; charset=utf-8`, which browsers do not
        // render as HTML, so this is not reported.
        [HttpGet(Name = "Search")]
        public IActionResult Search(string query)
        {
            string result = "You searched for: " + query;
            return new ContentResult() { Content = result };
        }

        [HttpGet(Name = "SearchHtml")]
        public IActionResult SearchHtml(string query) // $ Source[cs/web/content-result-xss]
        {
            string result = "<p>You searched for: " + query + "</p>";
            return new ContentResult() { Content = result, ContentType = "text/html" }; // $ Alert[cs/web/content-result-xss]
        }

        [HttpGet(Name = "SearchXhtml")]
        public IActionResult SearchXhtml(string query) // $ Source[cs/web/content-result-xss]
        {
            return new ContentResult()
            {
                Content = "<p>" + query + "</p>", // $ Alert[cs/web/content-result-xss]
                ContentType = "application/xhtml+xml; charset=utf-8"
            };
        }

        [HttpGet(Name = "SearchHtmlProperty")]
        public IActionResult SearchHtmlProperty(string query) // $ Source[cs/web/content-result-xss]
        {
            var r = new ContentResult();
            r.ContentType = "text/html; charset=utf-8";
            r.Content = "<p>" + query + "</p>"; // $ Alert[cs/web/content-result-xss]
            return r;
        }

        [HttpGet(Name = "SearchHtmlInitializer")]
        public IActionResult SearchHtmlInitializer(string query) // $ Source[cs/web/content-result-xss]
        {
            var r = new ContentResult { ContentType = "text/html" };
            r.Content = "<p>" + query + "</p>"; // $ Alert[cs/web/content-result-xss]
            return r;
        }

        [HttpGet(Name = "SearchDifferentResult")]
        public IActionResult SearchDifferentResult(string query)
        {
            var html = new ContentResult { ContentType = "text/html" };
            var plain = new ContentResult();
            plain.Content = "<p>" + query + "</p>";
            return plain;
        }

        [HttpGet(Name = "SearchHelper")]
        public IActionResult SearchHelper(string query) // $ Source[cs/web/content-result-xss]
        {
            return Content("<p>" + query + "</p>", "text/html"); // $ Alert[cs/web/content-result-xss]
        }

        // Safe: HTML encoded.
        [HttpGet(Name = "SearchEncoded")]
        public IActionResult SearchEncoded(string query)
        {
            return new ContentResult() { Content = "<p>" + WebUtility.HtmlEncode(query) + "</p>", ContentType = "text/html" };
        }

        // Safe: non-HTML content types.
        [HttpGet(Name = "SearchJson")]
        public IActionResult SearchJson(string query)
        {
            Content(query);
            Content(query, "text/plain");
            return new ContentResult() { Content = query, ContentType = "application/json" };
        }

        [HttpGet(Name = "SearchPlainTextProfile")]
        public IActionResult SearchPlainTextProfile(string query)
        {
            return new ContentResult() { Content = query, ContentType = "text/plain; profile=html" };
        }

        [HttpGet]
        public IActionResult NamedHtml(string query)
        {
            return Content(contentType: "text/html", content: query); // BAD
        }

        [HttpGet]
        public IActionResult NamedPlain(string query)
        {
            return Content(contentType: query, content: "text/html"); // GOOD
        }

        [HttpGet]
        public IActionResult ReassignedResult(string query)
        {
            var result = new ContentResult { ContentType = "text/html" };
            result = new ContentResult();
            result.Content = query; // GOOD
            return result;
        }

        [HttpGet]
        public IActionResult ReassignedAfterProperty(string query)
        {
            var result = new ContentResult();
            result.ContentType = "text/html";
            result = new ContentResult();
            result.Content = query; // GOOD
            return result;
        }

        private ContentResult Content(string value, string contentType, int unused)
        {
            return new ContentResult { Content = value };
        }

        [HttpGet]
        public IActionResult OtherOverload(string query)
        {
            return Content(query, "text/html", 0); // GOOD
        }

        [HttpGet]
        public IActionResult DiscardedResult(string query)
        {
            var unused = new ContentResult { Content = query, ContentType = "text/html" }; // GOOD
            return Content("safe", "text/plain");
        }

        [HttpGet]
        public IActionResult DiscardedHelper(string query)
        {
            Content(query, "text/html"); // GOOD
            return Content("safe", "text/plain");
        }

        [HttpGet]
        public IActionResult HtmlWhitespace(string query)
        {
            return Content(query, "text/html \t; charset=utf-8"); // BAD
        }

        [HttpGet]
        public IActionResult XhtmlWhitespace(string query)
        {
            return new ContentResult { Content = query, ContentType = "application/xhtml+xml ; charset=utf-8" }; // BAD
        }

        [HttpGet]
        public IActionResult InvalidHtmlPrefix(string query)
        {
            return Content(query, "text/html-extra; charset=utf-8"); // GOOD
        }

        [HttpGet]
        public IActionResult HiddenContent(string query)
        {
            return new HiddenContentResult { Content = query, ContentType = "text/html" }; // GOOD
        }

        [HttpGet]
        public IActionResult HiddenContentType(string query)
        {
            return new HiddenContentTypeResult { Content = query, ContentType = "text/html" }; // GOOD
        }

        [HttpGet]
        public IActionResult InheritedContent(string query)
        {
            return new InheritedContentResult { Content = query, ContentType = "text/html" }; // BAD
        }

        [HttpGet]
        public IActionResult InitializerContentOverwritten(string query)
        {
            var result = new ContentResult { Content = query, ContentType = "text/html" };
            result.Content = "safe";
            return result;
        }

        [HttpGet]
        public IActionResult InitializerContentEncoded(string query)
        {
            var result = new ContentResult { Content = query, ContentType = "text/html" };
            result.Content = WebUtility.HtmlEncode(query);
            return result;
        }

        [HttpGet]
        public IActionResult InitializerTypeOverwritten(string query)
        {
            var result = new ContentResult { Content = query, ContentType = "text/html" };
            result.ContentType = "text/plain";
            return result;
        }

        [HttpGet]
        public IActionResult HelperContentOverwritten(string query)
        {
            var result = Content(query, "text/html");
            result.Content = "safe";
            return result;
        }

        [HttpGet]
        public IActionResult HelperContentEncoded(string query)
        {
            var result = Content(query, "text/html");
            result.Content = WebUtility.HtmlEncode(query);
            return result;
        }

        [HttpGet]
        public IActionResult HelperTypeOverwritten(string query)
        {
            var result = Content(query, "text/html");
            result.ContentType = "text/plain";
            return result;
        }

        [HttpGet]
        public IActionResult ConditionalOverwrite(string query, bool safe)
        {
            var result = Content(query, "text/html"); // BAD
            if (safe)
                result.Content = "safe";
            return result;
        }

        [HttpGet]
        public IActionResult EarlyReturn(string query, bool early)
        {
            var result = Content(query, "text/html"); // BAD
            if (early)
                return result;
            result.Content = "safe";
            return result;
        }

        [HttpGet]
        public IActionResult DifferentObjectOverwrite(string query)
        {
            var result = Content(query, "text/html"); // BAD
            var other = Content("safe", "text/html");
            other.Content = "safe";
            return result;
        }

        [HttpGet]
        public IActionResult UnsafeReplacement(string query)
        {
            var result = Content(query, "text/html"); // BAD
            result.Content = query;
            return result;
        }

        [HttpGet]
        public IActionResult HelperReplacedWithUnsafeContent(string query)
        {
            var result = Content("safe", "text/html");
            result.Content = query; // BAD
            return result;
        }

        [HttpGet]
        public IActionResult HelperEncodedThenUnsafeContent(string query)
        {
            var result = Content(WebUtility.HtmlEncode(query), "text/html");
            result.Content = query; // BAD
            return result;
        }

        [HttpGet]
        public IActionResult HelperPlainReplacedWithUnsafeContent(string query)
        {
            var result = Content("safe", "text/plain");
            result.Content = query; // GOOD
            return result;
        }

        [HttpGet]
        public IActionResult HelperContentTypeResetBeforeContent(string query)
        {
            var result = Content("safe", "text/html");
            result.ContentType = "text/plain";
            result.Content = query; // GOOD
            return result;
        }

        [HttpGet]
        public IActionResult OtherHelperReplacedWithUnsafeContent(string query)
        {
            var result = Content("safe", "text/html");
            var other = Content("safe", "text/html");
            other.Content = query; // GOOD
            return result;
        }

        [HttpGet]
        public IActionResult HelperUnsafeContentThenSafe(string query)
        {
            var result = Content("safe", "text/html");
            result.Content = query;
            result.Content = "safe"; // GOOD
            return result;
        }

        [HttpGet]
        public IActionResult HelperUnsafeContentTwice(string query)
        {
            var result = Content("safe", "text/html");
            result.Content = query;
            result.Content = query; // BAD
            return result;
        }

        [HttpGet]
        public IActionResult HelperUnsafeContentThenFinallySafe(string query)
        {
            var result = Content("safe", "text/html");
            try
            {
                result.Content = query;
                return result;
            }
            finally
            {
                result.Content = "safe";
            }
        }

        [HttpGet]
        public IActionResult FinallyReplacesSafeContent(string query)
        {
            var result = Content(query, "text/html"); // BAD
            try
            {
                result.Content = "safe";
                return result;
            }
            finally
            {
                result.Content = query;
            }
        }
    }

    public class HiddenContentResult : ContentResult
    {
        public new string Content { get; set; }
    }

    public class HiddenContentTypeResult : ContentResult
    {
        public new string ContentType { get; set; }
    }

    public class InheritedContentResult : ContentResult { }

    [ApiController]
    public class EncodingController : ControllerBase
    {
        public override ContentResult Content(string content, string contentType)
        {
            return base.Content(WebUtility.HtmlEncode(content), contentType);
        }

        [HttpGet]
        public IActionResult EncodedOverride(string query)
        {
            return Content(query, "text/html"); // GOOD
        }
    }

    [ApiController]
    public class OtherResponseController : ControllerBase
    {
        [HttpGet]
        public void Writes(string query)
        {
            var html = new HttpResponse { ContentType = "text/html" };
            var plain = new HttpResponse { ContentType = "text/plain", XContentTypeOptions = "nosniff" };
            html.WriteAsync(query);
            plain.WriteAsync(query);
            html.WriteAsync(query, System.Text.Encoding.UTF8);
            plain.WriteAsync(query, System.Text.Encoding.UTF8);
        }

        [HttpGet]
        public void Status(string query)
        {
            var response = new System.Web.HttpResponse();
            response.StatusDescription = query;
            response.Write(query); // BAD: independent positive control for the standard XSS query
        }

        [HttpGet]
        public void StatusBase(string query, System.Web.HttpResponseBase response)
        {
            response.StatusDescription = query;
        }

        [HttpGet]
        public void Literals(string query)
        {
            var encoded = new System.Web.UI.WebControls.Literal { Mode = System.Web.UI.WebControls.LiteralMode.Encode };
            var unencoded = new System.Web.UI.WebControls.Literal { Mode = System.Web.UI.WebControls.LiteralMode.PassThrough };
            encoded.Text = query;
            unencoded.Text = query;
        }
    }
}
