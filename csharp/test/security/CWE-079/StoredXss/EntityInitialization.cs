using System;
using System.Web.UI;
using System.Web.UI.WebControls;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace Test
{
    public class InitializedComment
    {
        public int Id { get; set; }
        public string Body { get; set; } = ReadBody();

        private static string ReadBody() => throw new NotImplementedException();
    }

    public class ConstructedComment
    {
        public ConstructedComment(string body) => Body = body;

        public int Id { get; set; }
        public string Body { get; set; }
    }

    public class AccessorComment
    {
        public int Id { get; set; }
        public string Body { get; set; }

        public bool Refresh
        {
            set { if (value) Body = "fixed replacement"; }
        }
    }

    public record CopiedComment
    {
        public int Id { get; set; }
        public string Body { get; set; }

        public void RenderCopy(IHtmlHelper html)
        {
            html.Raw(new CopiedComment(this).Body); // $ Alert[cs/web/stored-xss]
            html.Raw(new CopiedComment { Body = "fixed text" }.Body); // GOOD: the parameterless constructor copies no state.
        }
    }

    public class InitializationContext : DbContext
    {
        public DbSet<InitializedComment> InitializedComments { get; set; }
        public DbSet<ConstructedComment> ConstructedComments { get; set; }
        public DbSet<AccessorComment> AccessorComments { get; set; }
        public DbSet<CopiedComment> CopiedComments { get; set; }
    }

    public class InitializationView
    {
        public void Render(IHtmlHelper html, string body)
        {
            html.Raw(new InitializedComment().Body); // $ Alert[cs/web/stored-xss]
            html.Raw(new ConstructedComment(body).Body); // $ Alert[cs/web/stored-xss]
        }

        public void RenderAfterOtherMemberAccess(IHtmlHelper html)
        {
            var comment = new AccessorComment();
            comment.Refresh = true;
            html.Raw(comment.Body); // $ Alert[cs/web/stored-xss]
            html.Raw(new AccessorComment { Id = 1, Refresh = true }.Body); // $ Alert[cs/web/stored-xss]
            html.Raw(new AccessorComment { Id = 1, Body = "fixed text" }.Body); // GOOD: all used properties are auto-implemented.
        }

        public void CheckDirectRenderPaths(HtmlTextWriter writer, bool skipMode, bool skipRender)
        {
            var literal = new Literal();
            literal.Text = new ConstructedComment("fixed text").Body; // $ Alert[cs/web/stored-xss]
            if (skipMode)
                goto Render;
            literal.Mode = LiteralMode.Encode;
            if (skipRender)
                return;
        Render:
            literal.RenderControl(writer);
            throw new InvalidOperationException();
        }
    }
}
