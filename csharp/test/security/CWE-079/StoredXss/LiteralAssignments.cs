using System.Web.UI.WebControls;
using Microsoft.AspNetCore.Mvc.Rendering;

namespace Test
{
    public class LiteralAssignments
    {
        public void UpdateModeWithMask(Comment comment)
        {
            var literal = new Literal();
            literal.Mode &= LiteralMode.Encode;
            literal.Text = comment.Body; // $ Alert[cs/web/stored-xss]
        }

        public void AppendText(Comment comment)
        {
            var literal = new Literal();
            literal.Text += comment.Body; // $ Alert[cs/web/stored-xss]
        }

        public void AssignTuple(Comment comment)
        {
            var literal = new Literal();
            (literal.Text, _) = (comment.Body, "unused"); // $ Alert[cs/web/stored-xss]
        }

        public void AssignTextFromSafeTupleElement(Comment comment)
        {
            var literal = new Literal();
            (literal.Text, _) = ("label", comment.Body);
        }

        public void ReadAfterTupleAssignment(IHtmlHelper html, string body)
        {
            var comment = new Comment();
            (comment.Body, _) = (body, "unused");
            html.Raw(comment.Body); // $ Alert[cs/web/stored-xss]
        }

        public void ReadAfterConstantTupleAssignment(IHtmlHelper html, string body)
        {
            var comment = new Comment();
            (comment.Body, _) = ("label", body);
            html.Raw(comment.Body);
        }
    }
}
