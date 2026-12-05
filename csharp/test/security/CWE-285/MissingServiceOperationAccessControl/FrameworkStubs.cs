using System;
using System.Security.Principal;

namespace System.ServiceModel
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Interface)]
    public sealed class ServiceContractAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class OperationContractAttribute : Attribute { }

    public sealed class ServiceSecurityContext
    {
        public static ServiceSecurityContext Current => null;
        public IIdentity PrimaryIdentity => null;
    }

    public sealed class OperationContext
    {
        public static OperationContext Current => null;
        public Channels.MessageHeaders IncomingMessageHeaders => null;
        public ServiceSecurityContext ServiceSecurityContext => null;
    }
}

namespace System.ServiceModel.Channels
{
    public sealed class MessageHeaders { }
}

namespace System.ServiceModel.Description
{
    public interface IOperationBehavior { }
    public interface IServiceBehavior { }
}

namespace System.ServiceModel.Web
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class WebInvokeAttribute : Attribute
    {
        public string Method { get; set; }
    }
}

namespace System.Security.Permissions
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method, AllowMultiple = true, Inherited = false)]
    public sealed class PrincipalPermissionAttribute : Attribute
    {
        public PrincipalPermissionAttribute(SecurityAction action) { }
        public string Role { get; set; }
    }
}

namespace System.Web.Http
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class HttpDeleteAttribute : Attribute { }
}

namespace Microsoft.AspNetCore.Authorization
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public class AuthorizeAttribute : Attribute
    {
        public string Roles { get; set; }
    }

    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Method)]
    public sealed class AllowAnonymousAttribute : Attribute { }
}
