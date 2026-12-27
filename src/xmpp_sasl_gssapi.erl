%%%-------------------------------------------------------------------
%%% Licensed under the Apache License, Version 2.0 (the "License");
%%% you may not use this file except in compliance with the License.
%%% You may obtain a copy of the License at
%%%
%%%     http://www.apache.org/licenses/LICENSE-2.0
%%%
%%% Unless required by applicable law or agreed to in writing, software
%%% distributed under the License is distributed on an "AS IS" BASIS,
%%% WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
%%% See the License for the specific language governing permissions and
%%% limitations under the License.
%%%
%%%-------------------------------------------------------------------
%%% The SASL mechanism GSSAPI, RFC 4752, as far as XMPP is concerned.
%%%
%%% Whoever offers this mechanism does the Kerberos part of it, in the fun
%%% that it returns from check_password_fun(<<"GSSAPI">>, State). It is called
%%% with what the client sent, and returns another one for the next message.
%%%
%%% The ExtraInfo that may come with the user is sasl2_extra_auth_info in the
%%% state that handle_auth_success/4 gets, with SASL as well as with SASL2.
-module(xmpp_sasl_gssapi).
-behaviour(xmpp_sasl).

-export([mech_new/7, mech_step/2, format_error/1]).

-type step_fun() :: fun((ClientIn :: binary()) ->
			    {continue, ServerOut :: binary(), step_fun()} |
			    {ok, User :: binary(), AuthModule :: module()} |
			    {ok, User :: binary(), AuthModule :: module(), ExtraInfo :: term()} |
			    {error, error_reason()}).
-type error_reason() :: {atom(), binary()}.
-export_type([step_fun/0, error_reason/0]).

-spec format_error(error_reason()) -> {atom(), binary()}.
format_error({Condition, Text}) ->
    {Condition, Text}.

mech_new(_Mech, _CB, _PD, _Mechs, _UAId, _Host, #{check_password := Step}) ->
    Step.

mech_step(Step, ClientIn) when is_function(Step, 1) ->
    case Step(ClientIn) of
	{continue, ServerOut, NextStep} ->
	    {continue, ServerOut, NextStep};
	{ok, User, AuthModule} ->
	    %% The fun has seen what the client asked for, and this is the answer
	    {ok, [{username, User}, {authzid, User}, {auth_module, AuthModule}]};
	{ok, User, AuthModule, ExtraInfo} ->
	    {ok, [{username, User}, {authzid, User}, {auth_module, AuthModule},
		  {extra_info, ExtraInfo}]};
	{error, Reason} ->
	    {error, Reason}
    end;
mech_step(_, _) ->
    %% That's a fun to check passwords with
    {error, {'invalid-mechanism', <<"GSSAPI is not supported here">>}}.
