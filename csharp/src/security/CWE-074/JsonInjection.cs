using System.Text.Json;

class Example
{
    void ParseValue(string value)
    {
        JsonDocument.Parse("{\"item\":\"" + value + "\"}"); // BAD

        string json = JsonSerializer.Serialize(new { item = value });
        JsonDocument.Parse(json); // GOOD
    }
}
