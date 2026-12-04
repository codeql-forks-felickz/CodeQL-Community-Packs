namespace Newtonsoft.Json
{
    public static class JsonConvert
    {
        public static string SerializeObject(object value) => null;
        public static string ToString(string value) => null;
        public static T DeserializeObject<T>(string value) => default(T);
        public static void PopulateObject(string value, object target) { }
    }
}

namespace Newtonsoft.Json.Linq
{
    public class JToken
    {
        public static JToken Parse(string json) => null;
    }

    public class JObject : JToken
    {
        public static new JObject Parse(string json) => null;
    }

    public class JArray : JToken
    {
        public static new JArray Parse(string json) => null;
    }
}
