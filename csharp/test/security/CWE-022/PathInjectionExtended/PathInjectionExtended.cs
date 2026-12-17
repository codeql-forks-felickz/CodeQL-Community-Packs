using System;
using System.Data.SqlClient;
using System.IO;
using System.Text;
using System.Web;

public class PathHandler
{
    public void ProcessRequest(HttpContext context)
    {
        string path = context.Request.QueryString["path"];

        // BAD: A null check does not validate path segments.
        if (path != null)
        {
            File.ReadAllText(path);
        }

        // BAD: Rebuilding a path from individual characters must preserve taint.
        string rebuilt = "";
        for (int i = 0; i < path.Length; i++)
        {
            rebuilt += path[i];
        }
        File.ReadAllText(rebuilt);

        // BAD: A character comparison does not make a copied path character safe.
        string guardedRebuilt = "";
        for (int i = 0; i < path.Length; i++)
        {
            char c = path[i];
            if (c != 'x')
            {
                guardedRebuilt += c;
            }
        }
        File.ReadAllText(guardedRebuilt);

        // GOOD: Parsing to a primitive and formatting it back cannot preserve traversal.
        File.ReadAllText(int.Parse(path).ToString());

        // GOOD: A fixed allow-list value is safe.
        if (path == "known.txt")
        {
            File.ReadAllText(path);
        }

        // BAD: This modeled file-reading constructor is a path sink.
        using (var reader = new StreamReader(path))
        {
            reader.ReadToEnd();
        }

        // BAD: A StreamReader subclass passes the path to its base constructor.
        using (var reader = new PathReader(path))
        {
            reader.ReadToEnd();
        }

        // BAD: Named argument order does not change the path parameter.
        using (var reader = new StreamReader(encoding: Encoding.UTF8, path: path))
        {
            reader.ReadToEnd();
        }

        // GOOD: This overload reads stream content; the first argument is not a path.
        using (var streamReader = new StreamReader(new MemoryStream(Encoding.UTF8.GetBytes(path))))
        {
            streamReader.ReadToEnd();
        }

        // BAD: This modeled response API sends a file selected by path.
        context.Response.WriteFile(path);

        // BAD: The path remains the first parameter despite named-argument ordering.
        var response = new PathResponse();
        response.WriteFile(readIntoBuffer: true, filename: path);
        response.TransmitFile(length: 1, filename: path, offset: 0);

        // GOOD: Writing the string as response content does not access a file path.
        context.Response.Write(path);

        // GOOD: This is an unrelated SQL-injection sink, not a path sink.
        var command = new SqlCommand(path);
    }
}

public class PathReader : StreamReader
{
    public PathReader(string path) : base(path)
    {
    }
}

public class PathResponse : HttpResponseBase
{
    public void WriteFile(string filename, bool readIntoBuffer)
    {
    }

    public void TransmitFile(string filename, long offset, long length)
    {
    }
}
