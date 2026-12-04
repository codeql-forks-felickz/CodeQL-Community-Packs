using System;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using System.Text.Json.Nodes;
using System.Threading.Tasks;
using Microsoft.AspNetCore.Mvc.RazorPages;
using Newtonsoft.Json;
using Newtonsoft.Json.Linq;

namespace JsonInjectionTests
{
    public class JsonInputPage : PageModel
    {
        private static string BuildPayload(string value)
        {
            return "{\"item\":\"" + value + "\"}"; // BAD
        }

        public Task OnPostAsync(string value, int number)
        {
            string cookie = Request.Cookies["item"];

            JsonDocument.Parse("{\"item\":\"" + cookie + "\"}"); // BAD
            JsonDocument.Parse($"{{\"item\":\"{value}\"}}"); // BAD
            JsonDocument.Parse(string.Format("{{\"item\":\"{1}\"}}", "fixed", value)); // BAD
            JsonDocument.Parse(string.Format("{{\"item\":\"{0}\"}}", new object[] { value })); // BAD

            string body = "{";
            body += "\"item\":\"" + value + "\""; // BAD
            body += "}";
            JsonNode.Parse(body);

            _ = new StringContent(BuildPayload(value), Encoding.UTF8, "application/json");
            _ = new StringContent("{\"item\":\"" + value + "\"}", Encoding.UTF8, "text/json"); // BAD
            _ = new StringContent("{\"item\":\"" + value + "\"}", Encoding.UTF8, "application/problem+json; charset=utf-8"); // BAD
            _ = new StringContent("{\"item\":\"" + value + "\"}", Encoding.UTF8, new MediaTypeHeaderValue("application/json")); // BAD

            JObject.Parse("{\"item\":\"" + value + "\"}"); // BAD
            JToken.Parse("{\"item\":\"" + value + "\"}"); // BAD
            JArray.Parse("{\"item\":\"" + value + "\"}"); // BAD
            JsonConvert.DeserializeObject<object>("{\"item\":\"" + value + "\"}"); // BAD
            JsonConvert.PopulateObject("{\"item\":\"" + value + "\"}", new object()); // BAD
            System.Text.Json.JsonSerializer.Deserialize<object>("{\"item\":\"" + value + "\"}"); // BAD
            JsonDocument.Parse("{\"item\":\"" + HtmlEncoder.Default.Encode(value) + "\"}"); // BAD

            JsonDocument.Parse("{\"count\":" + number + "}"); // GOOD: numeric value
            JsonDocument.Parse("{\"item\":" + System.Text.Json.JsonSerializer.Serialize(value) + "}"); // GOOD
            JsonDocument.Parse("{\"item\":\"" + JavaScriptEncoder.Default.Encode(value) + "\"}"); // GOOD
            JsonDocument.Parse("{\"item\":\"" + JsonEncodedText.Encode(value).ToString() + "\"}"); // GOOD
            JsonDocument.Parse("{\"item\":" + JsonConvert.SerializeObject(value) + "}"); // GOOD
            JsonDocument.Parse("{\"item\":" + JsonConvert.ToString(value) + "}"); // GOOD
            JsonDocument.Parse(string.Format("{{\"item\":\"{0}\"}}", "fixed", value)); // GOOD: unused argument
            JsonDocument.Parse("{\"item\":\"constant\"}"); // GOOD: constant JSON
            _ = new StringContent("{\"item\":\"" + value + "\"}", Encoding.UTF8, "application/notjson"); // GOOD
            _ = new StringContent("item=" + value, Encoding.UTF8, "application/x-www-form-urlencoded"); // GOOD
            Console.WriteLine("{\"item\":\"" + value + "\"}"); // GOOD: not consumed as JSON

            return Task.CompletedTask;
        }
    }
}
