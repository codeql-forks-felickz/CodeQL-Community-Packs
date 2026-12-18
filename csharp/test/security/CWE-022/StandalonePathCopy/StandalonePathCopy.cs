using System.Web;

public static class StandalonePathCopy
{
    public static void Check(HttpContext stub)
    {
        string value = stub.Request.QueryString["fixture"];
        string rebuilt = "", guardedRebuilt = "", lettersOnly = "";

        for (int i = 0; i < value.Length; ++i)
        {
            rebuilt += value[i];
            char character = value[i];
            if (character != 'x')
                guardedRebuilt += character;
            if (character == 'a')
                lettersOnly += character;
        }

        stub.Response.WriteFile(rebuilt);
        stub.Response.WriteFile(guardedRebuilt);
        stub.Response.WriteFile(lettersOnly);
    }
}
