// Minimal framework stubs (System.Web, EF Core, ASP.NET Core MVC). System.Data and the base class library come from the framework stubs.
using System.Collections;
using System.Collections.Generic;

namespace System.Web
{
    public class HttpRequest
    {
        public System.Collections.Specialized.NameValueCollection QueryString => null;
        public System.Collections.Specialized.NameValueCollection Params => null;
    }

}

namespace System.Web.UI
{
    public class Control
    {
        public virtual ControlCollection Controls => null;
        public virtual void RenderControl(HtmlTextWriter writer) { }
    }

    public class ControlCollection
    {
        public virtual void Add(Control child) { }
    }

    public class HtmlTextWriter { }

    public class Page : Control
    {
        public System.Web.HttpRequest Request => null;
    }
}

namespace System.Web.UI.WebControls
{
    public enum LiteralMode
    {
        Transform,
        PassThrough,
        Encode
    }

    public class WebControl : System.Web.UI.Control { }

    public class Label : WebControl
    {
        public virtual string Text { get; set; }
    }

    public class TextBox : WebControl
    {
        public virtual string Text { get; set; }
    }

    public class Literal : System.Web.UI.Control
    {
        public string Text { get; set; }
        public LiteralMode Mode { get; set; }
    }
}

namespace System.Web.UI.HtmlControls
{
    public class HtmlGenericControl : System.Web.UI.Control
    {
        public string InnerHtml { get; set; }
        public string InnerText { get; set; }
    }
}

namespace Microsoft.EntityFrameworkCore
{
    public class DbContext
    {
        public int SaveChanges() => 0;
    }

    public abstract class DbSet<TEntity> : IEnumerable<TEntity> where TEntity : class
    {
        public virtual void Add(TEntity entity) { }
        public IEnumerator<TEntity> GetEnumerator() => null;
        IEnumerator IEnumerable.GetEnumerator() => null;
    }
}

namespace System.Data.Entity
{
    public class DbContext : IDisposable
    {
        public int SaveChanges() => 0;
        public void Dispose() { }
    }

    public abstract class DbSet<TEntity> : IEnumerable<TEntity> where TEntity : class
    {
        public virtual TEntity Add(TEntity entity) => entity;
        public IEnumerator<TEntity> GetEnumerator() => null;
        IEnumerator IEnumerable.GetEnumerator() => null;
    }
}

namespace Microsoft.AspNetCore.Html
{
    public interface IHtmlContent { }
}

namespace Microsoft.AspNetCore.Mvc.Rendering
{
    public interface IHtmlHelper
    {
        Microsoft.AspNetCore.Html.IHtmlContent Raw(string value);
        Microsoft.AspNetCore.Html.IHtmlContent Raw(object value);
        string Encode(string value);
    }
}
