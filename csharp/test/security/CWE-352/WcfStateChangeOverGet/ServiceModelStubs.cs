using System;

namespace System.ServiceModel
{
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Interface)]
    public sealed class ServiceContractAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class OperationContractAttribute : Attribute { }
}

namespace System.ServiceModel.Web
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class WebGetAttribute : Attribute { }

    [AttributeUsage(AttributeTargets.Method)]
    public sealed class WebInvokeAttribute : Attribute
    {
        public string Method { get; set; }
    }
}

namespace Microsoft.AspNetCore.Mvc
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class HttpPutAttribute : Attribute { }
}

namespace OtherFramework
{
    [AttributeUsage(AttributeTargets.Method)]
    public sealed class WebGetAttribute : Attribute { }
}
