using System;
using System.Collections.Generic;
using System.Data;
using System.Data.Common;
using System.Web;
using System.Web.UI;
using System.Web.UI.HtmlControls;
using System.Web.UI.WebControls;
using Microsoft.AspNetCore.Mvc.Rendering;
using Microsoft.EntityFrameworkCore;

namespace Test
{
    // ---------------------------------------------------------------------
    // Entity Framework entities, rendered with Html.Raw (Razor-style view).
    // ---------------------------------------------------------------------
    public class Comment
    {
        public int Id { get; set; }
        public string Body { get; set; }
    }

    public class Product
    {
        public int ProductId { get; set; }
        public string ProductName { get; set; }
        public int Quantity { get; set; }

        // Helpers that interpolate stored fields into HTML.
        public string ToSummaryHtml() => $"<div class=\"product\">{ProductName}</div>"; // $ Source[cs/web/stored-xss]

        public string ToDetailHtml() => "<h1>" + ProductName + "</h1><p>Qty: " + Quantity + "</p>"; // $ Source[cs/web/stored-xss]

        public string ToSafeSummaryHtml() => $"<div class=\"product\">{HttpUtility.HtmlEncode(ProductName)}</div>";
    }

    public class StoreContext : DbContext
    {
        public DbSet<Comment> Comments { get; set; }
        public DbSet<Product> Products { get; set; }
    }

    public class CommentsController
    {
        private readonly StoreContext db = new StoreContext();

        // Remote data is persisted through EF.
        public void Create(Comment comment)
        {
            db.Comments.Add(comment);
            db.SaveChanges();
        }

        public IEnumerable<Comment> Index() => db.Comments;
    }

    // Emulates the code generated for `Views/Comments/Index.cshtml`.
    public class CommentsIndexView
    {
        public void Render(IHtmlHelper Html, IEnumerable<Comment> Model)
        {
            foreach (var item in Model)
            {
                Html.Raw(item.Body); // BAD: stored data is written as raw HTML. $ Alert[cs/web/stored-xss]
                // Safe: encoded before being written raw.
                Html.Raw(Html.Encode(item.Body));
                // Safe: integer field.
                Html.Raw(item.Id);
            }
        }
    }

    public class InMemoryEntityView
    {
        public void RenderConstantEntities(IHtmlHelper Html)
        {
            var comment = new Comment { Body = "fixed text" };
            Html.Raw(comment.Body); // GOOD: a locally created entity with a constant value is not database input.
            Html.Raw(new Comment { Body = "fixed text" }.Body); // GOOD: the same for an entity that is never stored in a variable.

            var assigned = new Comment();
            assigned.Body = "fixed text";
            Html.Raw(assigned.Body); // GOOD: the only value ever written to the property is a constant.
        }

        public void RenderPopulatedEntity(IHtmlHelper Html)
        {
            var loaded = new Comment();
            Populate(loaded);
            Html.Raw(loaded.Body); // BAD: the entity escapes to a helper that may fill it from the database. $ Alert[cs/web/stored-xss]
        }

        public void RenderEntityWithComputedValue(IHtmlHelper Html, string suffix)
        {
            var comment = new Comment { Body = "fixed text" };
            comment.Body += suffix;
            Html.Raw(comment.Body); // BAD: a non-constant value is appended, so it is not provably constant. $ Alert[cs/web/stored-xss]
        }

        private static void Populate(Comment comment) { }
    }

    // ---------------------------------------------------------------------
    // Product pages rendering the helper output into Label / InnerHtml.
    // ---------------------------------------------------------------------
    public class ProductDetails : Page
    {
        protected Label lblSummary;
        protected HtmlGenericControl divDetail;
        protected TextBox txtName;
        protected Label lblSafe;
        protected Literal lblStoredLiteral;

        public void Show(StoreContext db)
        {
            foreach (var product in db.Products)
            {
                lblSummary.Text = product.ToSummaryHtml(); // BAD: stored data is written to a Label. $ Alert[cs/web/stored-xss]
                divDetail.InnerHtml = product.ToDetailHtml(); // BAD: stored data is written to InnerHtml. $ Alert[cs/web/stored-xss]
                // Safe: encoded in the helper.
                lblSafe.Text = product.ToSafeSummaryHtml();
                // Safe: TextBox.Text is HTML encoded when rendered.
                txtName.Text = product.ProductName;
                // Safe: InnerText is HTML encoded when rendered.
                divDetail.InnerText = product.ProductName;
            }
        }

        public void RenderStoredLiteral(Comment comment)
        {
            lblStoredLiteral.Text = comment.Body; // BAD: stored data is written to a Literal without encoding. $ Alert[cs/web/stored-xss]
        }

        public void RenderPassThroughLiteral(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.PassThrough;
            literal.Text = comment.Body; // BAD: PassThrough renders stored markup as HTML. $ Alert[cs/web/stored-xss]
        }

        public void RenderEncodedModeLiteral(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            literal.Text = comment.Body; // GOOD: Encode mode HTML-encodes Text.
        }

        public void RenderEncodedModeLiteralSetAfterText(Comment comment)
        {
            var literal = new Literal();
            literal.Text = comment.Body;
            literal.Mode = LiteralMode.Encode; // GOOD: the final rendering mode encodes Text.
        }

        public void RenderConditionallyEncodedLiteral(Comment comment, bool encode)
        {
            var literal = new Literal();
            if (encode)
            {
                literal.Mode = LiteralMode.Encode;
            }
            literal.Text = comment.Body; // BAD: this is not encoded when encode is false. $ Alert[cs/web/stored-xss]
        }

        public void RenderEncodeThenPassThroughLiteral(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            literal.Mode = LiteralMode.PassThrough;
            literal.Text = comment.Body; // BAD: the final mode renders stored markup. $ Alert[cs/web/stored-xss]
        }

        public void RenderAfterReassigningEncodedLiteral(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            literal = new Literal();
            literal.Text = comment.Body; // BAD: the new Literal is not in Encode mode. $ Alert[cs/web/stored-xss]
        }

        public void RenderAfterConditionallyOverridingMode(Comment comment, bool passThrough)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            if (passThrough)
            {
                literal.Mode = LiteralMode.PassThrough;
            }
            literal.Text = comment.Body; // BAD: the final mode may be PassThrough. $ Alert[cs/web/stored-xss]
        }

        public void RenderAliasedLiteralAfterOverride(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            var alias = literal;
            alias.Mode = LiteralMode.PassThrough;
            literal.Text = comment.Body; // BAD: the alias changes the same Literal to PassThrough. $ Alert[cs/web/stored-xss]
        }

        public void RenderEscapedLiteralAfterOverride(Comment comment)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            SetLiteralPassThrough(literal);
            literal.Text = comment.Body; // BAD: the escaped control may be changed to PassThrough. $ Alert[cs/web/stored-xss]
        }

        private static void SetLiteralPassThrough(Literal literal)
        {
            literal.Mode = LiteralMode.PassThrough;
        }

        public void RenderEncodedModeLiteralWithRenderControl(Comment comment, HtmlTextWriter writer)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            literal.Text = comment.Body; // GOOD: Encode mode is set before the control is rendered.
            literal.RenderControl(writer);
        }

        public void RenderEncodedModeLiteralAddedToControls(Comment comment)
        {
            var literal = new Literal();
            literal.Text = comment.Body; // Attachment allows other code to change the mode. $ Alert[cs/web/stored-xss]
            literal.Mode = LiteralMode.Encode;
            Controls.Add(literal);
        }

        public void RenderLiteralBeforeEncodeMode(Comment comment, HtmlTextWriter writer)
        {
            var literal = new Literal();
            literal.Text = comment.Body; // BAD: the control is rendered before Encode mode is set. $ Alert[cs/web/stored-xss]
            literal.RenderControl(writer);
            literal.Mode = LiteralMode.Encode;
        }

        public void RenderEncodedLiteralThenPassThrough(Comment comment, HtmlTextWriter writer)
        {
            var literal = new Literal();
            literal.Mode = LiteralMode.Encode;
            literal.Text = comment.Body; // BAD: the mode is changed to PassThrough after Encode. $ Alert[cs/web/stored-xss]
            Controls.Add(literal);
            literal.Mode = LiteralMode.PassThrough;
        }

        public void RenderEncodedValueToLiteral(Comment comment)
        {
            var literal = new Literal();
            literal.Text = HttpUtility.HtmlEncode(comment.Body); // GOOD: the stored value is encoded before assignment.
        }

        public void RenderToUnrelatedLiteral(Comment comment)
        {
            var literal = new UnrelatedData.Literal();
            literal.Text = comment.Body; // GOOD: an unrelated Literal.Text property is not an HTML sink.
        }

        public void CheckInMemoryDataRow(IHtmlHelper Html)
        {
            var table = new DataTable();
            var row = table.NewRow();
            row["value"] = "in-memory value";
            Html.Raw(row["value"]); // GOOD: an in-memory row is not evidence of database input.
        }

        public void CheckSameNamedUnrelatedDataRow(IHtmlHelper Html)
        {
            var row = new UnrelatedData.DataRow();
            row["value"] = "unrelated in-memory value";
            Html.Raw(row["value"]); // GOOD: a same-named unrelated type is not a database source.
        }

        public void CheckEncodedStoredValue(IHtmlHelper Html, Comment comment)
        {
            Html.Raw(HttpUtility.HtmlEncode(comment.Body)); // GOOD: stored data is encoded before the raw HTML write.
        }

        public void CheckSafeStoredRendering(Comment comment)
        {
            txtName.Text = comment.Body; // GOOD: TextBox.Text is HTML encoded when rendered.
            divDetail.InnerText = comment.Body; // GOOD: InnerText is HTML encoded when rendered.
        }
    }

    // ---------------------------------------------------------------------
    // Web Forms page that persists comments through ADO.NET helpers and
    // renders them from a DataSet into a Literal.
    // ---------------------------------------------------------------------
    public class DbProvider
    {
        private readonly DbCommand command;
        private readonly DbDataAdapter adapter;

        public void AddComment(string productCode, string email, string comment)
        {
            command.CommandText = "INSERT INTO Comments VALUES (@p, @e, @c)";
            command.ExecuteNonQuery();
        }

        public DataSet GetCommentsForProduct(string productCode)
        {
            DataSet ds = new DataSet();
            adapter.Fill(ds);
            return ds;
        }

        public DataSet GetReplacedCommentsForProduct(string productCode)
        {
            DataSet ds = new DataSet();
            adapter.Fill(ds);
            ds = new DataSet();
            return ds;
        }

        public DbDataReader GetCommentsReader() => command.ExecuteReader(); // $ Source[cs/web/stored-xss]
    }

    public class StoredXSS : Page
    {
        protected TextBox txtEmail;
        protected TextBox txtComment;
        protected Literal lblComments;
        protected Literal lblSafeComments;
        protected Label lblReflected;
        protected Label lblReaderComments;
        private readonly DbProvider du = new DbProvider();

        protected void btnSave_Click(object sender, EventArgs e)
        {
            du.AddComment("1", txtEmail.Text, txtComment.Text);
            LoadComments();
        }

        protected void LoadComments()
        {
            DataSet ds = du.GetCommentsForProduct("1");
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += "<strong>Email:</strong>" + row["email"] + "<br/>";
                comments += "<strong>Comment:</strong><br/>" + row["comment"] + "<br/><hr/>";
            }
            lblComments.Text = comments; // BAD: filled DataRow values reach a Literal. $ Alert[cs/web/stored-xss]
        }

        protected void LoadCommentsSafe()
        {
            DataSet ds = du.GetCommentsForProduct("1");
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += HttpUtility.HtmlEncode(row.Field<string>("email"));
                comments += HttpUtility.HtmlEncode(row["comment"].ToString());
            }
            lblSafeComments.Text = comments;
        }

        protected void LoadCommentsFromUnfilledDataSet()
        {
            DataSet ds = new DataSet();
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += row["comment"].ToString();
            }
            lblComments.Text = comments; // GOOD: this DataSet was not filled from a database.
        }

        protected void LoadCommentsFromDifferentDataSet()
        {
            DataSet filled = du.GetCommentsForProduct("1");
            DataSet ds = new DataSet();
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += row["comment"].ToString();
            }
            lblComments.Text = comments; // GOOD: rows come from ds, not the filled DataSet.
        }

        protected void LoadCommentsFromReplacedCallerDataSet()
        {
            DataSet ds = du.GetCommentsForProduct("1");
            ds = new DataSet();
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += row["comment"].ToString();
            }
            lblComments.Text = comments; // GOOD: the filled DataSet was replaced before the rows are read.
        }

        protected void LoadCommentsFromReplacedHelperDataSet()
        {
            DataSet ds = du.GetReplacedCommentsForProduct("1");
            string comments = string.Empty;
            foreach (DataRow row in ds.Tables[0].Rows)
            {
                comments += row["comment"].ToString();
            }
            lblComments.Text = comments; // GOOD: the helper returns a DataSet other than the one it filled.
        }

        protected void LoadCommentsFromReader()
        {
            DbDataReader reader = du.GetCommentsReader(); // $ Source[cs/web/stored-xss]
            string comments = string.Empty;
            while (reader.Read())
            {
                comments += "<p>" + reader["comment"] + "</p>";
            }
            lblReaderComments.Text = comments; // BAD: stored reader data is written to a Label. $ Alert[cs/web/stored-xss]
        }

        // Reflected XSS into a Label, which the standard `cs/web/xss` query models.
        protected void Search()
        {
            string q = Request.QueryString["q"]; // $ Source[cs/web/xss]
            lblReflected.Text = "Results for " + q; // BAD: reflected request data reaches a Label. $ Alert[cs/web/xss]
        }

        protected void SearchIntoLiteral()
        {
            string q = Request.QueryString["literal"]; // $ Source[cs/web/xss]
            lblComments.Text = q; // BAD: demonstrates the standard query's Literal.Text reflected-source gap.
        }
    }
}

namespace UnrelatedData
{
    public class DataRow
    {
        public object this[string columnName] { get => null; set { } }
    }

    public class Literal
    {
        public string Text { get; set; }
    }
}
