using System;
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

    public class InitializationContext : DbContext
    {
        public DbSet<InitializedComment> InitializedComments { get; set; }
        public DbSet<ConstructedComment> ConstructedComments { get; set; }
    }

    public class InitializationView
    {
        public void Render(IHtmlHelper html, string body)
        {
            html.Raw(new InitializedComment().Body); // $ Alert[cs/web/stored-xss]
            html.Raw(new ConstructedComment(body).Body); // $ Alert[cs/web/stored-xss]
        }
    }
}
