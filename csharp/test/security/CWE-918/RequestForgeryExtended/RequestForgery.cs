using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc;

namespace RequestForgeryTests
{
    [Route("api/[controller]")]
    public class ImportController : Controller
    {
        private static readonly HttpClient client = new HttpClient();

        // BAD: a query-string value is used as the request URL.
        [HttpGet("import")]
        public async Task<IActionResult> Import()
        {
            var url = HttpContext.Request.Query["url"].ToString();
            HttpResponseMessage response = await client.GetAsync(url);
            return Ok(await response.Content.ReadAsStringAsync());
        }

        // BAD: the URL is wrapped in a `Uri` before use.
        [HttpGet("uri")]
        public async Task<string> ImportUri(string url)
        {
            return await client.GetStringAsync(new Uri(url));
        }

        // BAD: the URL is used to build a request message.
        [HttpGet("message")]
        public async Task<HttpResponseMessage> ImportMessage(string url)
        {
            var request = new HttpRequestMessage(HttpMethod.Get, url);
            return await client.SendAsync(request);
        }

        // BAD: a scheme-only prefix still lets the caller pick the host.
        [HttpGet("scheme")]
        public async Task<string> ImportHost(string host)
        {
            return await client.GetStringAsync("http://" + host);
        }

        // BAD: `WebRequest.Create` with a user-provided URL.
        [HttpGet("webrequest")]
        public WebResponse ImportWebRequest(string url)
        {
            return WebRequest.Create(url).GetResponse();
        }

        // BAD: a user-provided base address.
        [HttpGet("baseaddress")]
        public void SetBaseAddress(string url)
        {
            var c = new HttpClient();
            c.BaseAddress = new Uri(url);
        }

        // GOOD: the URL is checked against a trusted base URI before use.
        [HttpGet("allowlisted")]
        public async Task<string> ImportAllowListed(string url)
        {
            var trusted = new Uri("https://imports.example.com/");
            var target = new Uri(url);
            if (trusted.IsBaseOf(target))
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // GOOD: the host of the URL is compared against a trusted value before use.
        [HttpGet("hostcheck")]
        public async Task<string> ImportHostChecked(string url)
        {
            var target = new Uri(url);
            if (target.Host == "imports.example.com")
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        private const string TrustedImportHost = "imports.example.com";

        // GOOD: the host of the URL is compared against a trusted constant before use.
        [HttpGet("hostcheck-constant")]
        public async Task<string> ImportHostCheckedAgainstConstant(string url)
        {
            var target = new Uri(url);
            if (target.Host == TrustedImportHost)
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // BAD: the host is compared against another user-provided value.
        [HttpGet("hostcheck-user-value")]
        public async Task<string> ImportHostCheckedAgainstUserValue(string url, string requestedHost)
        {
            var target = new Uri(url);
            if (target.Host == requestedHost)
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // GOOD: the URL must start with a trusted scheme and host.
        [HttpGet("prefixcheck")]
        public async Task<string> ImportPrefixChecked(string url)
        {
            if (url.StartsWith("https://imports.example.com/"))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: a scheme-only prefix check does not restrict the host.
        [HttpGet("schemecheck")]
        public async Task<string> ImportSchemeChecked(string url)
        {
            if (url.StartsWith("https://"))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // GOOD: user input only selects a path or query on a fixed host.
        [HttpGet("fixedhost")]
        public async Task<string> ImportFixedHost(string id)
        {
            var a = await client.GetStringAsync("https://api.example.com/users?id=" + id);
            var b = await client.GetStringAsync($"https://api.example.com/users/{id}");
            return a + b;
        }

        // GOOD: user input only selects a path on a fixed host.
        [HttpGet("format-path")]
        public async Task<string> ImportFormattedFixedHost(string id)
        {
            return await client.GetStringAsync(string.Format("https://api.example.com/users/{0}", id));
        }

        // BAD: user input selects the host of a formatted URL.
        [HttpGet("format-authority")]
        public async Task<string> ImportFormattedUserHost(string host)
        {
            return await client.GetStringAsync(string.Format("https://{0}/v1", host));
        }

        // BAD: checking a URL against itself does not restrict the host.
        [HttpGet("self-base")]
        public async Task<string> ImportSelfBase(string url)
        {
            var target = new Uri(url);
            if (target.IsBaseOf(target))
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // BAD: the allowlist contains user input.
        [HttpGet("tainted-allowlist")]
        public async Task<string> ImportTaintedAllowList(string url)
        {
            var allowedUrls = new List<string>();
            allowedUrls.Add(url);
            if (allowedUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // GOOD: constant URL.
        [HttpGet("constant")]
        public async Task<string> ImportConstant()
        {
            return await client.GetStringAsync("https://api.example.com/users");
        }

        // BAD: only one of the possible prefixes fixes the host.
        [HttpGet("mixed-prefix")]
        public async Task<string> ImportMixedPrefix(string url, bool useDefault)
        {
            var prefix = useDefault ? "https://api.example.com/" : url;
            return await client.GetStringAsync(prefix + "users");
        }

        // BAD: only one of the possible prefixes fixes the host.
        [HttpGet("mixed-prefix-check")]
        public async Task<string> ImportMixedPrefixCheck(string url, string fallback)
        {
            var prefix = "https://api.example.com/";
            if (fallback != null)
            {
                prefix = fallback;
            }
            if (url.StartsWith(prefix))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: the helper compares the host against a caller-provided value.
        [HttpGet("helper-hostcheck")]
        public async Task<string> ImportViaHelper(string url, string requestedHost)
        {
            return await FetchIfHostMatches(url, requestedHost);
        }

        private async Task<string> FetchIfHostMatches(string url, string host)
        {
            var target = new Uri(url);
            if (target.Host == host)
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // BAD: the helper checks the URL against a caller-provided base.
        [HttpGet("helper-base")]
        public async Task<string> ImportViaBaseHelper(string url, string baseUrl)
        {
            return await FetchIfUnderBase(new Uri(baseUrl), url);
        }

        private async Task<string> FetchIfUnderBase(Uri trusted, string url)
        {
            var target = new Uri(url);
            if (trusted.IsBaseOf(target))
            {
                return await client.GetStringAsync(target);
            }
            return null;
        }

        // BAD: the URL reaches a request message through a subclass constructor.
        [HttpGet("message-subclass")]
        public async Task<HttpResponseMessage> ImportMessageSubclass(string url)
        {
            return await client.SendAsync(new ImportRequest(url));
        }

        private static readonly HashSet<string> AllowedUrls = new HashSet<string>
        {
            "https://imports.example.com/feed"
        };

        // GOOD: the URL must be a member of a trusted allowlist.
        [HttpGet("allowlist")]
        public async Task<string> ImportAllowListMember(string url)
        {
            if (AllowedUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: a custom `Contains` method is not a collection membership check.
        [HttpGet("custom-contains")]
        public async Task<string> ImportCustomContains(string url)
        {
            var validator = new SubstringValidator();
            if (validator.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: numeric values can still select the host.
        [HttpGet("numeric-host")]
        public async Task<string> ImportNumericHost(int a, int b, int c, int d)
        {
            return await client.GetStringAsync($"http://{a}.{b}.{c}.{d}/");
        }

        private static readonly HashSet<string> IgnoreCaseUrls = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
        {
            "https://imports.example.com/feed"
        };

        // GOOD: a built-in string comparer still compares the full URL.
        [HttpGet("allowlist-ignorecase")]
        public async Task<string> ImportAllowListIgnoreCase(string url)
        {
            if (IgnoreCaseUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        private static readonly HashSet<string> PathComparedUrls = new HashSet<string>(new PathComparer())
        {
            "https://imports.example.com/feed"
        };

        // BAD: the allowlist compares URLs by path only.
        [HttpGet("allowlist-comparer")]
        public async Task<string> ImportAllowListCustomComparer(string url)
        {
            if (PathComparedUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: the membership check compares URLs by path only.
        [HttpGet("allowlist-explicit-comparer")]
        public async Task<string> ImportAllowListExplicitComparer(string url)
        {
            if (AllowedUrls.Contains(url, new PathComparer()))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: enum values can still carry a numeric host part.
        [HttpGet("enum-host")]
        public async Task<string> ImportEnumHost(string input)
        {
            var octet = (Octet)int.Parse(input);
            return await client.GetStringAsync($"http://{(int)octet}.0.0.1/");
        }

        private static readonly SortedSet<string> PathOrderedUrls = new SortedSet<string>(new PathOrderComparer())
        {
            "https://imports.example.com/feed"
        };

        // BAD: the sorted allowlist orders URLs by path only.
        [HttpGet("allowlist-sorted-comparer")]
        public async Task<string> ImportAllowListSortedComparer(string url)
        {
            if (PathOrderedUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        private static readonly HashSet<string> FactoryUrls = new[] { "https://imports.example.com/feed" }.ToHashSet(new PathComparer());

        // BAD: the factory-created allowlist compares URLs by path only.
        [HttpGet("allowlist-factory-comparer")]
        public async Task<string> ImportAllowListFactoryComparer(string url)
        {
            if (FactoryUrls.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        // BAD: a local alias of the path-only allowlist is used for the membership check.
        [HttpGet("allowlist-alias-comparer")]
        public async Task<string> ImportAllowListAliasComparer(string url)
        {
            var allowed = PathComparedUrls;
            if (allowed.Contains(url))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }

        private static readonly UrlList TrustedHosts = new UrlList { "https://imports.example.com/feed" };

        // BAD: this `Contains` overload is a substring check, not collection membership.
        [HttpGet("allowlist-subclass-overload")]
        public async Task<string> ImportAllowListSubclassOverload(string url)
        {
            if (TrustedHosts.Contains(url, "example.com"))
            {
                return await client.GetStringAsync(url);
            }
            return null;
        }
    }

    public class UrlList : List<string>
    {
        public bool Contains(string url, string substring) => url.Contains(substring);
    }

    public class PathOrderComparer : IComparer<string>
    {
        public int Compare(string x, string y) => string.CompareOrdinal(new Uri(x).AbsolutePath, new Uri(y).AbsolutePath);
    }

    public enum Octet
    {
        Zero
    }

    public class PathComparer : IEqualityComparer<string>
    {
        public bool Equals(string x, string y) => new Uri(x).AbsolutePath == new Uri(y).AbsolutePath;

        public int GetHashCode(string obj) => 0;
    }

    public class SubstringValidator
    {
        public bool Contains(string url) => url.Contains("example.com");
    }

    public class ImportRequest : HttpRequestMessage
    {
        public ImportRequest(string url) : base(HttpMethod.Get, url) { }
    }

    [ApiController]
    [Route("[controller]")]
    public class WebServiceController : ControllerBase
    {
        // BAD: `WebClient.DownloadString` with a user-provided URL.
        [HttpPost(Name = "CallWebService")]
        public void CallWebService(string url)
        {
            WebClient client = new WebClient();
            string response = client.DownloadString(url);
        }

        // BAD: `WebClient.DownloadData` with a user-provided URL.
        [HttpPost(Name = "CallWebServiceData")]
        public byte[] CallWebServiceData(string url)
        {
            using var client = new WebClient();
            return client.DownloadData(new Uri(url));
        }

        // GOOD: user input is only sent as the request body, not the destination.
        [HttpPost(Name = "Upload")]
        public string Upload(string body)
        {
            using var client = new WebClient();
            return client.UploadString("https://api.example.com/upload", body);
        }
    }
}
