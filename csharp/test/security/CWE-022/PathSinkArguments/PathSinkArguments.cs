using System.IO;
using System.Text;

namespace System.Web
{
    public class HttpResponse
    {
        public void WriteFile(string filename) { }
        public void WriteFile(string filename, bool readIntoBuffer) { }
        public void WriteFile(string filename, long offset, long length) { }
        public void TransmitFile(string filename) { }
        public void TransmitFile(string filename, long offset, long length) { }
    }

    public class HttpResponseBase
    {
        public virtual void WriteFile(string filename, bool readIntoBuffer) { }
        public virtual void TransmitFile(string filename, long offset, long length) { }
        public void Write(string text) { }
    }
}

class OverriddenResponse : System.Web.HttpResponseBase
{
    public override void WriteFile(string path, bool readIntoBuffer) { }
    public override void TransmitFile(string path, long offset, long length) { }
}

class PathSinkArguments
{
    void Check(System.Web.HttpResponse response, System.Web.HttpResponseBase responseBase,
        OverriddenResponse overridden)
    {
        response.WriteFile("direct-write-single");
        response.WriteFile(readIntoBuffer: true, filename: "direct-write");
        response.WriteFile(offset: 0, filename: "direct-write-range", length: 1);
        response.TransmitFile("direct-transmit-single");
        response.TransmitFile(length: 1, filename: "direct-transmit", offset: 0);
        responseBase.TransmitFile(offset: 0, length: 1, filename: "base-transmit");
        overridden.WriteFile(readIntoBuffer: true, path: "override-write");
        overridden.TransmitFile(length: 1, offset: 0, path: "override-transmit");
        responseBase.Write("ordinary-write");
    }

    void Check(Encoding encoding, FileStreamOptions options)
    {
        _ = new StreamReader("reader-path");
        _ = new StreamReader("reader-bool", true);
        _ = new StreamReader("reader-options", options);
        _ = new StreamReader("reader-encoding", encoding);
        _ = new StreamReader("reader-encoding-bool", encoding, true);
        _ = new StreamReader("reader-buffer", encoding, true, 1024);
        _ = new StreamReader("reader-encoding-options", encoding, true, options);
    }
}
