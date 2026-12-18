namespace System.Web
{
    public class HttpResponse
    {
        public void WriteFile(string filename, bool readIntoBuffer) { }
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

class ResponseSinkArguments
{
    void Check(System.Web.HttpResponse response, System.Web.HttpResponseBase responseBase,
        OverriddenResponse overridden)
    {
        response.WriteFile(readIntoBuffer: true, filename: "direct-write");
        response.TransmitFile(length: 1, filename: "direct-transmit", offset: 0);
        responseBase.TransmitFile(offset: 0, length: 1, filename: "base-transmit");
        overridden.WriteFile(readIntoBuffer: true, path: "override-write");
        overridden.TransmitFile(length: 1, offset: 0, path: "override-transmit");
        responseBase.Write("ordinary-write");
    }
}
